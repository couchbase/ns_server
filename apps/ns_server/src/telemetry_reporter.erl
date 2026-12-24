%% @author Couchbase <info@couchbase.com>
%% @copyright 2026-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.

%% @doc This process sends telemetry reports to a portal at regular intervals.

-module(telemetry_reporter).

-include("ns_common.hrl").
-include_lib("ns_common/include/cut.hrl").

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").
-include("ns_test.hrl").
-endif.


-behaviour(gen_server).

%% API
-export([start_link/0, config_key/0, build_settings/0, ingest/2,
         max_external_payload_size/0, push_report/1]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-define(SERVER, {via, leader_registry, ?MODULE}).

-define(CONFIG_KEY, telemetry).
-define(TABLE, external_payloads).
-define(SENDS_METRIC, <<"telemetry_sends">>).

-record(state, {
                enabled = true :: boolean(),
                report_timer_ref :: undefined | timer:tref(),
                report_pid :: undefined | pid(),
                push_waiter :: undefined | gen_server:from(),
                max_external_nodes = 0 :: integer()
               }).

%%%===================================================================
%%% API
%%%===================================================================

start_link() ->
    misc:start_singleton(gen_server, ?MODULE, [], []).

config_key() ->
    ?CONFIG_KEY.

build_settings() ->
    Settings = ns_config:read_key_fast(?CONFIG_KEY, #{}),
    maps:merge(default_config(), Settings).

ingest(Opts, Payload) ->
    gen_server:call(?SERVER, {ingest, Opts, Payload}).

max_external_payload_size() ->
    get_setting(external_nodes_max_payload_bytes, build_settings()).

%% Send a report and return its result
-spec push_report(#{}) -> success | {failure, binary()} |
          {error, disabled | unsupported | report_in_progress}.
push_report(TestSettings) ->
    case maps:get(reporting_enabled, TestSettings, false) of
        true ->
            case misc:wait_for_global_name(?MODULE) of
                failed ->
                    %% An older orchestrator without even an older version of
                    %% telemetry won't have the expected process
                    {error, unsupported};
                ok ->
                    Call = {push_report, TestSettings},
                    %% The report times out its own requests, which can take
                    %% longer than the default call timeout
                    case gen_server:call(?SERVER, Call, infinity) of
                        %% An older node replies ok without handling the call
                        ok -> {error, unsupported};
                        Result -> Result
                    end
            end;
        false ->
            {error, disabled}
    end.

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

init([]) ->
    Self = self(),
    ns_pubsub:subscribe_link(ns_config_events, handle_config_event(Self, _)),
    create_metric(),
    ets:new(?TABLE, [named_table, set]),
    {ok, update_config(#state{})}.

handle_call({ingest, _Opts, _Payload}, _From,
            #state{enabled = false} = State) ->
    %% Only scheduled reports clear payloads, so they could build up
    {reply, ok, State};
handle_call({ingest, Opts, Payload}, _From,
            #state{max_external_nodes = MaxExternalNodes} = State) ->
    {reply, ingest_external_payload(Opts, Payload, MaxExternalNodes), State};
handle_call({push_report, HiddenSettings}, From,
            #state{report_pid = undefined, push_waiter = undefined} = State) ->
    NewReportPid = send_report(HiddenSettings, push),
    {noreply, State#state{report_pid = NewReportPid,
                          push_waiter = From}};
handle_call({push_report, _}, _From, #state{} = State) ->
    {reply, {error, report_in_progress}, State};
handle_call(_Call, _From, State) ->
    {reply, ok, State}.

handle_cast(_Info, State) ->
    {noreply, State}.

handle_info(report, #state{enabled = true,
                           report_pid = undefined} = State) ->
    NewReportPid = send_report(build_settings(), scheduled),
    {noreply, State#state{report_pid = NewReportPid}};
handle_info(report, State) ->
    %% Ignore unnecessary report message, when either reporting is disabled, or
    %% a report is already in progress
    {noreply, State};
handle_info({report_done, Result, Sent},
            #state{push_waiter = Waiter} = State) ->
    %% Match the version too, so a payload updated during the report is kept
    lists:foreach(
      fun ({Key, Version}) ->
              ets:match_delete(?TABLE, {Key, '_', Version})
      end,
      Sent),
    case Waiter of
        undefined -> ok;
        _ -> gen_server:reply(Waiter, Result)
    end,
    {noreply, State#state{report_pid = undefined, push_waiter = undefined}};
handle_info(config_change, State) ->
    {noreply, update_config(State)};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

%%%===================================================================
%%% Internal functions
%%%===================================================================

handle_config_event(Self, {?CONFIG_KEY, _}) ->
    Self ! config_change;
handle_config_event(_, _) ->
    ok.

create_metric() ->
    lists:foreach(
      fun (Result) ->
              ns_server_stats:create_counter(
                {?SENDS_METRIC, [{result, Result}]})
      end, [success, failure]).

update_metric(Result) ->
    ns_server_stats:notify_counter(
      {?SENDS_METRIC, [{result, Result}]}).

ingest_external_payload(#{product_name := ProductName, instance_id := Instance},
                        Payload, MaxExternalNodes) ->
    Key = {list_to_binary(ProductName), Instance},
    IsUpdate = ets:member(?TABLE, Key),
    case IsUpdate orelse ets:info(?TABLE, size) < MaxExternalNodes of
        true ->
            ets:insert(?TABLE, {Key, Payload, erlang:unique_integer()}),
            ok;
        false ->
            {error, too_many_payloads}
    end.

update_config(State0) ->
    Config = build_settings(),

    Enabled = get_setting(reporting_enabled, Config),
    %% Payloads can't be updated while reporting is off, so clear them rather
    %% than send outdated ones in a push or once it's turned back on
    Enabled orelse ets:delete_all_objects(?TABLE),
    MaxExternalNodes = get_setting(external_nodes_max_count, Config),
    State1 = State0#state{enabled = Enabled,
                          max_external_nodes = MaxExternalNodes},

    %% Update the reporter state
    ReportIntervalHours = get_setting(reporting_interval_hours, Config),
    restart_timer(State1, round(timer:hours(ReportIntervalHours))).

default_config() ->
    #{reporting_enabled => true,
      reporting_interval_hours => 2,
      reporting_timeout_seconds => 1,
      reporting_endpoint => <<"couchbase.fleetmanager.internal">>,
      reporting_port => 443,
      external_nodes_max_payload_bytes => 10_240,  %% 10KiB
      external_nodes_max_count => 100}.

-spec get_setting(Key, #{Key => Value}) -> Value when
      Key :: reporting_enabled |
             reporting_interval_hours |
             reporting_timeout_seconds |
             reporting_endpoint |
             reporting_port |
             external_nodes_max_payload_bytes |
             external_nodes_max_count,
      Value :: term().
get_setting(Key, Config) ->
    maps:get(Key, Config).

restart_timer(#state{report_timer_ref = undefined} = State,
              ReportIntervalMs) ->
    %% Immediately start a report after re-configuring
    self() ! report,
    {ok, Ref} = timer:send_interval(ReportIntervalMs, report),
    State#state{report_timer_ref = Ref};
restart_timer(#state{report_timer_ref = TRef} = State, ReportIntervalMs) ->
    %% We need to make sure there is only one timer at any given moment,
    %% otherwise the system would be fragile to future changes or diag/evals
    timer:cancel(TRef),
    restart_timer(State#state{report_timer_ref = undefined}, ReportIntervalMs).

send_report(Config, Type) ->
    Parent = self(),
    spawn_link(
      fun () ->
              Payloads = ets:tab2list(?TABLE),
              %% A crash here would take down the reporter, which sends a new
              %% report on restart, so it could keep crashing
              Result =
                  try
                      Endpoint = get_setting(reporting_endpoint, Config),
                      URL = binary_to_list(Endpoint),
                      Port = get_setting(reporting_port, Config),
                      Report = create_report(Payloads),
                      Timeout = timer:seconds(
                                  get_setting(reporting_timeout_seconds,
                                              Config)),
                      post(URL, Port, Report, Timeout)
                  catch
                      _:Error:Stack ->
                          ?log_error("Sending telemetry report crashed with "
                                     "error: ~p~nStacktrace: ~p",
                                     [Error, Stack]),
                          {failure,
                           <<"Internal error, see logs for details">>}
                  end,
              MetricResult = case Result of
                                 success -> success;
                                 {failure, _} -> failure
                             end,
              update_metric(MetricResult),
              %% A push can go to another portal, so its payloads are left for
              %% the next scheduled report
              Sent = [{Key, Version} || Type =:= scheduled,
                                        {Key, _, Version} <- Payloads],
              Parent ! {report_done, Result, Sent}
      end).

post(URL, Port, Body, Timeout) ->
    Scheme = https,
    Request = {Scheme, URL, Port, "/api/v1/ingest/telemetry",
               "application/json", Body},
    case menelaus_rest:json_request_hilevel(post, Request,
                                            ?HIDE({basic_auth, "", ""}),
                                            [{connect_timeout, Timeout},
                                             {server_verification, false}]) of
        ok ->
            ?log_debug("Telemetry report sent successfuly"),
            success;
        {error, rest_error, Reason, _} ->
            %% When the portal isn't available, we will usually get an
            %% nxdomain error, so we don't need to log it at error level
            ?log_debug("Sending telemetry report failed. Error: ~s",
                       [Reason]),
            {failure, Reason};
        {client_error, JsonResponse} ->
            %% Error from portal itself
            Encoded = ejson:encode(JsonResponse),
            ?log_debug("Telemetry report rejected by portal. Error: ~s",
                       [Encoded]),
            {failure, Encoded};
        {error, bad_json, Reason, _} ->
            ?log_debug("Telemetry report response could not be parsed. "
                       "Error: ~s", [Reason]),
            {failure, Reason};
        {ok, _JsonResponse} ->
            %% Ignore unexpected success payload
            ?log_debug("Telemetry report sent successfuly. Ignored "
                       "unexpected response"),
            success
    end.

build_product() ->
    #{prod => build_prod(),
      name => build_name(),
      version => build_version()}.

%% The stable product identifier, as opposed to the display name returned by
%% build_name/0.  Reported so a consumer can key on an id that survives a
%% product rename.
build_prod() ->
    list_to_binary(cluster_compat_mode:prod()).

build_name() ->
    list_to_binary(cluster_compat_mode:prod_name()).

%% A product's effective compatibility version is composite -- the cluster
%% compat version plus the product compat version -- but a product compat
%% version is expected to be unique across cluster compat versions, so the
%% product compat version alone identifies it.  A product with no product
%% compat version -- Couchbase Server -- reports the cluster compat version.
build_version() ->
    case cluster_compat_mode:current_prod_compat_version() of
        undefined ->
            misc:compat_version_to_binary(
              cluster_compat_mode:get_compat_version());
        ProdCompatVersion ->
            ProdCompatVersion
    end.

build_node_version(Props) ->
    list_to_binary(
      proplists:get_value(ns_server,
                          proplists:get_value(version, Props, []),
                          "")).


build_edition(Node, Config) ->
    case cluster_compat_mode:is_enterprise(Node, Config) of
        true -> <<"enterprise">>;
        false -> <<"community">>
    end.

build_services(Node) ->
    lists:map(fun ns_cluster_membership:json_service_name/1,
              ns_cluster_membership:node_active_services(Node)).

build_external_nodes(ExternalPayloads) ->
    lists:foldl(
      fun ({{Product, _Instance}, PayloadEncoded, _Version}, Acc) ->
              PayloadDecoded = json:decode(PayloadEncoded),
              maps:update_with(Product, [PayloadDecoded | _],
                               [PayloadDecoded], Acc)

      end, #{}, ExternalPayloads).

%% Scope and collection names the Agent Catalog library creates
agent_catalog_collections() ->
    [{logs, {<<"agent_activity">>, <<"logs">>}},
     {tools, {<<"agent_catalog">>, <<"tools">>}},
     {prompts, {<<"agent_catalog">>, <<"prompts">>}}].

build_agent_catalog() ->
    Collections = agent_catalog_collections(),
    %% Don't let a failure here stop the rest of the report being sent
    Counts =
        try
            stats_interface:collection_item_counts(
              [C || {_, C} <- Collections],
              ns_cluster_membership:service_active_nodes(kv))
        catch
            _:Error:Stack ->
                ?log_error("Counting Agent Catalog documents crashed with "
                           "error: ~p~nStacktrace: ~p", [Error, Stack]),
                #{}
        end,
    maps:from_list([{Name, round(maps:get(C, Counts, 0))}
                    || {Name, C} <- Collections]).

create_report(ExternalPayloads) ->
    Config = ns_config:get(),
    Nodes = ns_node_disco:nodes_wanted(),
    NodesData =
        lists:map(
          fun (Node) ->
                  Props = ns_doctor:get_node(Node),
                  Os = iolist_to_binary(
                         proplists:get_value(system_arch, Props, "unknown")),
                  Hostname = iolist_to_binary(misc:extract_node_address(Node)),
                  Edition = build_edition(Node, Config),
                  Version = build_node_version(Props),
                  UptimeSeconds = proplists:get_value(wall_clock, Props, 0),
                  CoresLogical = proplists:get_value(cpu_count, Props, 0),
                  SystemStats = proplists:get_value(system_stats, Props, []),
                  CoresPhysical = proplists:get_value(cpu_host_cores_available,
                                                      SystemStats, 0),
                  RamBytesTotal = proplists:get_value(mem_total,
                                                      SystemStats, 0),
                  RamBytesUsed = proplists:get_value(mem_actual_used,
                                                     SystemStats, 0),
                  CgroupRamBytesTotal = proplists:get_value(mem_cgroup_limit,
                                                            SystemStats, 0),
                  CgroupRamBytesUsed = proplists:get_value(mem_cgroup_used,
                                                           SystemStats, 0),
                  StorageBytesTotal =
                      proplists:get_value(data_disk_bytes_available, Props, 0),
                  StorageBytesUsed =
                      proplists:get_value(data_disk_bytes_used, Props, 0),
                  Services = build_services(Node),
                  #{os => Os,
                    hostname => Hostname,
                    edition => Edition,
                    version => Version,
                    uptimeSeconds => UptimeSeconds,
                    cpuLogicalCores => CoresLogical,
                    cpuPhysicalCores => CoresPhysical,
                    ramBytesTotal => RamBytesTotal,
                    ramBytesUsed => RamBytesUsed,
                    cgroupRamBytesTotal => CgroupRamBytesTotal,
                    cgroupRamBytesUsed => CgroupRamBytesUsed,
                    storageBytesTotal => StorageBytesTotal,
                    storageBytesUsed => StorageBytesUsed,
                    services => Services}
          end, Nodes),

    Now = os:timestamp(),
    CollectedAt = list_to_binary(misc:timestamp_iso8601(Now, utc)),
    Product = build_product(),
    ClusterUuid = menelaus_web:get_uuid_formatted(),
    ExternalNodes = build_external_nodes(ExternalPayloads),
    AgentCatalog = build_agent_catalog(),
    BasePayload = #{collectedAt => CollectedAt,
                    product => Product,
                    clusterUuid => ClusterUuid,
                    externalNodes => ExternalNodes,
                    agentCatalog => AgentCatalog},
    ClusterDetails = #{nodes => NodesData},
    Payload1 = maps:merge(BasePayload, ClusterDetails),
    json:encode(Payload1).

-ifdef(TEST).
%% Timeout for things that should eventually happen, but not necessarily
%% immediately
-define(LONG_TIMEOUT, timer:seconds(60)).

report_keys() ->
    [<<"clusterUuid">>,
     <<"collectedAt">>,
     <<"nodes">>,
     <<"product">>,
     <<"externalNodes">>,
     <<"agentCatalog">>].

node_keys() ->
    [<<"cpuLogicalCores">>,
     <<"cpuPhysicalCores">>,
     <<"hostname">>,
     <<"os">>,
     <<"edition">>,
     <<"version">>,
     <<"ramBytesTotal">>,
     <<"ramBytesUsed">>,
     <<"cgroupRamBytesTotal">>,
     <<"cgroupRamBytesUsed">>,
     <<"services">>,
     <<"storageBytesTotal">>,
     <<"storageBytesUsed">>,
     <<"uptimeSeconds">>].

create_report_test_() ->
    {setup,
     fun () ->
             fake_ns_config:setup(),
             fake_chronicle_kv:setup(),
             %% keeps ns_doctor from polling the mocked ns_heart
             fake_chronicle_kv:update_snapshot(nodes_wanted, []),
             PidMap = mock_helpers:setup_mocks([ns_doctor_sup]),
             meck:expect(ns_node_disco, nodes_wanted, 0, [node()]),
             %% No prompts collection, so it should be reported as 0
             meck:expect(stats_interface, collection_item_counts, 2,
                         #{{<<"agent_activity">>, <<"logs">>} => 5.0,
                           {<<"agent_catalog">>, <<"tools">>} => 3}),
             PidMap
     end,
     fun (PidMap) ->
             mock_helpers:teardown(PidMap),
             fake_chronicle_kv:teardown(),
             fake_ns_config:teardown(),
             meck:unload()
     end,
     fun () ->
             Report = create_report([]),
             %% Convert back to maps for validation
             ReportMap = json:decode(list_to_binary(Report)),
             ?assertListsEqual(report_keys(), maps:keys(ReportMap)),
             [NodeMap] = maps:get(<<"nodes">>, ReportMap),
             ?assertListsEqual(node_keys(), maps:keys(NodeMap)),
             ?assertEqual(#{<<"logs">> => 5, <<"tools">> => 3,
                            <<"prompts">> => 0},
                          maps:get(<<"agentCatalog">>, ReportMap))
     end}.

push_report_test_() ->
    {foreach,
     %% Public, as each test runs in a different process to setup
     fun () ->
             fake_ns_config:setup(),
             %% Disable automatic reporting
             fake_ns_config:update_snapshot(
               [{?CONFIG_KEY, #{reporting_enabled => false}}]),
             fake_chronicle_kv:setup(),
             %% keeps ns_doctor from polling the mocked ns_heart
             fake_chronicle_kv:update_snapshot(nodes_wanted, []),
             PidMap1 = mock_helpers:setup_mocks([ns_doctor_sup,
                                                 leader_registry]),
             meck:expect(ns_node_disco, nodes_wanted, 0, [node()]),
             meck:expect(stats_interface, collection_item_counts, 2, #{}),
             {ok, Pid} = start_link(),
             PidMap1#{?MODULE => Pid}
     end,
     fun (PidMap) ->
             mock_helpers:teardown(PidMap),
             fake_chronicle_kv:teardown(),
             fake_ns_config:teardown(),
             meck:unload()
     end,
     [{"Disabled", fun push_report_disabled_t/0},
      {"Enabled", fun push_report_enabled_t/0},
      {"Rejected", fun push_report_rejected_t/0},
      {"Bad JSON", fun push_report_bad_json_t/0},
      {"Crash", fun push_report_crash_t/0},
      {"Payloads", fun scheduled_report_payloads_t/0},
      {"Push keeps payloads", fun push_report_payloads_t/0},
      {"Disabled reporting drops payloads",
       fun disabled_reporting_payloads_t/0}]}.

push_report_disabled_t() ->
    ?assertEqual({error, disabled}, push_report(#{})),
    ?assertEqual({error, disabled}, push_report(#{reporting_enabled => false})).

push_report_enabled_t() ->
    Parent = self(),
    expect_post(),
    Settings = (build_settings())#{reporting_enabled => true},

    %% Attempt a push async so that we can attempt another one at the same time
    spawn_link(
      fun() ->
              Result = push_report(Settings),
              Parent ! {result, Result}
      end),
    %% Wait for the report to be posted, which only happens once the first push
    %% has been accepted
    {ReportPid, _} = wait_for_post(),

    %% Attempting to push while another push is in progress fails
    ?assertEqual({error, report_in_progress}, push_report(Settings)),

    %% Send ok to the pid mecking the json request
    ReportPid ! {respond, ok},

    %% Receive the response back from the original call
    receive {result, Result} -> Result
    after ?LONG_TIMEOUT -> error(timeout) end.

push_report_rejected_t() ->
    Error = {[{<<"status">>, 422}]},
    meck:expect(menelaus_rest, json_request_hilevel, 4, {client_error, Error}),
    Settings = (build_settings())#{reporting_enabled => true},

    ?assertEqual({failure, <<"{\"status\":422}">>}, push_report(Settings)).

push_report_bad_json_t() ->
    Reason = <<"Malformed JSON response">>,
    meck:expect(menelaus_rest, json_request_hilevel, 4,
                {error, bad_json, Reason, {error, badarg, []}}),
    Settings = (build_settings())#{reporting_enabled => true},

    ?assertEqual({failure, Reason}, push_report(Settings)).

push_report_crash_t() ->
    meck:expect(menelaus_rest, json_request_hilevel, 4, unexpected),
    Settings = (build_settings())#{reporting_enabled => true},

    ?assertEqual({failure, <<"Internal error, see logs for details">>},
                 push_report(Settings)).

scheduled_report_payloads_t() ->
    enable_reporting(),
    ok = ingest_test_payload("a", 1),
    ok = ingest_test_payload("b", 1),
    {ReportPid, Body} = start_scheduled_report(),

    %% Payloads ingested during the report must survive it
    ok = ingest_test_payload("b", 2),
    ok = ingest_test_payload("c", 1),
    finish_report(ReportPid, ok),

    Report = json:decode(iolist_to_binary(Body)),
    #{<<"externalNodes">> := #{<<"product">> := Reported}} = Report,
    ?assertListsEqual([#{<<"id">> => <<"a">>, <<"v">> => 1},
                       #{<<"id">> => <<"b">>, <<"v">> => 1}], Reported),
    ?assertEqual([{<<"b">>, 2}, {<<"c">>, 1}], unsent_payloads()).

push_report_payloads_t() ->
    enable_reporting(),
    meck:expect(menelaus_rest, json_request_hilevel, 4, ok),
    ok = ingest_test_payload("a", 1),
    Settings = build_settings(),

    ?assertEqual(success, push_report(Settings)),
    ?assertEqual([{<<"a">>, 1}], unsent_payloads()).

disabled_reporting_payloads_t() ->
    ok = ingest_test_payload("a", 1),
    ?assertEqual([], unsent_payloads()),

    enable_reporting(),
    ok = ingest_test_payload("a", 1),
    ?assertEqual([{<<"a">>, 1}], unsent_payloads()),
    set_reporting(false),
    sync_reporter(),
    ?assertEqual([], unsent_payloads()).

%% Hold each post until the test sends the response
expect_post() ->
    Parent = self(),
    meck:expect(menelaus_rest, json_request_hilevel,
                fun (post, {_, _, _, _, _, Body}, _, _) ->
                        Parent ! {post_report, self(), Body},

                        receive {respond, Result} -> Result
                        after ?LONG_TIMEOUT -> error(timeout) end
                end).

set_reporting(Enabled) ->
    fake_ns_config:update_snapshot([{?CONFIG_KEY,
                                     #{reporting_enabled => Enabled}}]),
    leader_registry:send(?MODULE, config_change).

enable_reporting() ->
    expect_post(),
    set_reporting(true),
    %% Enabling reporting starts a report straight away
    {ReportPid, _} = wait_for_post(),
    finish_report(ReportPid, ok).

%% Return the report process and body once the report is posted
start_scheduled_report() ->
    leader_registry:send(?MODULE, report),
    wait_for_post().

wait_for_post() ->
    receive {post_report, Pid, Body} -> {Pid, Body}
    after ?LONG_TIMEOUT -> error(timeout) end.

finish_report(ReportPid, Response) ->
    ReportPid ! {respond, Response},
    %% The reporter forgets the report once it has handled its result
    true = misc:poll_for_condition(
             fun () ->
                     State = sys:get_state(
                               leader_registry:whereis_name(?MODULE)),
                     State#state.report_pid =:= undefined
             end, ?LONG_TIMEOUT, 10).

%% Return once the reporter has handled what this process sent it
sync_reporter() ->
    sys:get_state(leader_registry:whereis_name(?MODULE)),
    ok.

ingest_test_payload(Instance, V) ->
    Payload = #{id => list_to_binary(Instance), v => V},
    ingest(#{product_name => "product", instance_id => Instance},
           iolist_to_binary(json:encode(Payload))).

unsent_payloads() ->
    lists:sort([{Id, V} || {_, Encoded, _} <- ets:tab2list(?TABLE),
                           #{<<"id">> := Id, <<"v">> := V}
                               <- [json:decode(Encoded)]]).

-endif.

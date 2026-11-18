%% @author Couchbase <info@couchbase.com>
%% @copyright 2026-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.
%%
%% An ale sink that feeds log entries over TCP to a test harness as one JSON
%% object per line, so that tests can assert on what was logged without parsing
%% the on-disk format.  Both the ns_server and the babysitter VM start their
%% own and report to the same collector.
%%
%% It exists for cluster_run/cluster_tests only: it is started solely when the
%% log_tcp_sink application environment key is set, which nothing but
%% cluster_run does, and it refuses any target that is not on loopback so a
%% misconfiguration cannot send logs off the machine.
%%
%% Wire format, node -> collector:
%%
%%   {"hello":{"proto":1,"vm":"ns_server","node":"n_0@127.0.0.1",
%%             "rest_port":9000,"seq":0}}
%%   {"seq":1,"ts":1785366312854,"logger":"ns_server","severity":"warn",
%%    "node":"n_0@127.0.0.1","pid":"<0.1700.0>","reg_name":null,
%%    "module":"cb_crl","function":"apply_policy","line":432,"msg":"..."}
%%   {"gap":{"dropped":3,"since_seq":12}}
%%
%% and collector -> node, the only thing we ever read:
%%
%%   ping <token>   ->   {"pong":"<token>","seq":15}
%%
%% The pong is the barrier the harness needs: the ping lands in this process'
%% mailbox behind every {raw_log, ...} cast that was delivered before it, so
%% once the collector has read the pong it has also read everything that was
%% logged before it sent the ping.
-module(cb_log_tcp_sink).

-behaviour(gen_server).

-export([start_link/2, meta/0, maybe_start/3, maybe_report_status/1,
         parse_endpoint/1]).

-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-include("ns_common.hrl").
-include_lib("ale/include/ale.hrl").

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").
-endif.

-define(SINK_NAME, log_tcp).
-define(ENV_KEY, log_tcp_sink).
-define(PROTO_VERSION, 1).

-define(CONNECT_TIMEOUT_MS, 1000).
-define(CONNECT_RETRY_MS, 1000).
-define(SEND_TIMEOUT_MS, 5000).

%% A burst of entries before the collector accepts the connection is normal
%% (we are started early in the boot); beyond this we drop and report a gap.
-define(MAX_PENDING, 10000).
-define(MAX_PENDING_BYTES, 16 * 1024 * 1024).

-record(state, {vm :: atom(),
                host :: inet:socket_address() | inet:hostname(),
                port :: inet:port_number(),
                socket :: gen_tcp:socket() | undefined,
                seq = 0 :: non_neg_integer(),
                %% entries waiting for a connection, newest first
                pending = [] :: [iodata()],
                pending_num = 0 :: non_neg_integer(),
                pending_bytes = 0 :: non_neg_integer(),
                dropped = 0 :: non_neg_integer(),
                dropped_since = 0 :: non_neg_integer()}).

%% Start the sink and attach it to Loggers, if EnvApp's environment asks for it.
%% Vm names the VM we are running in, which is how the collector tells the
%% streams of one node apart.
%%
%% Nothing here logs: this runs inside ale:with_configuration_batching/1, where
%% the logger modules have not been recompiled yet and any log call fails with
%% undef.  Saying whether the sink is on is maybe_report_status/1's job.
maybe_start(EnvApp, Vm, Loggers) ->
    case endpoint(EnvApp) of
        {ok, {Host, Port}} ->
            do_start(Vm, Host, Port, Loggers);
        _ ->
            ok
    end.

%% Log whether the sink was started, and why not if it was asked for but
%% could not be.  Separate from maybe_start/3 because it has to run once
%% logging is fully configured, see above.
maybe_report_status(EnvApp) ->
    case endpoint(EnvApp) of
        undefined ->
            ok;
        {ok, {Host, Port}} ->
            ale:warn(?NS_SERVER_LOGGER,
                     "Log TCP sink is enabled, feeding logs to ~p:~b",
                     [Host, Port]);
        {error, Reason} ->
            {ok, Endpoint} = application:get_env(EnvApp, ?ENV_KEY),
            ale:error(?NS_SERVER_LOGGER,
                      "Log TCP sink is not started: ~p is not a usable "
                      "endpoint (~p)", [Endpoint, Reason])
    end.

do_start(Vm, Host, Port, Loggers) ->
    ok = ale:restart_sink(?SINK_NAME, ?MODULE,
                          [[{endpoint, {Host, Port}}, {vm, Vm}]]),
    lists:foreach(
      fun (Logger) ->
              ok = ale:add_sink(Logger, ?SINK_NAME, debug)
      end, Loggers).

endpoint(EnvApp) ->
    case misc:get_env_default(EnvApp, ?ENV_KEY, undefined) of
        undefined -> undefined;
        Endpoint -> parse_endpoint(Endpoint)
    end.

%% "127.0.0.1:9999" | "[::1]:9999" | "localhost:9999".  Only loopback targets
%% are accepted: this must not be able to ship logs off the machine.
parse_endpoint(Endpoint) when is_list(Endpoint); is_binary(Endpoint) ->
    Str = string:trim(unicode:characters_to_list(Endpoint)),
    case string:split(Str, ":", trailing) of
        [HostStr, PortStr] ->
            try list_to_integer(PortStr) of
                Port when Port > 0, Port < 65536 ->
                    parse_host(string:trim(HostStr, both, "[]"), Port);
                _ ->
                    {error, bad_port}
            catch
                error:badarg ->
                    {error, bad_port}
            end;
        _ ->
            {error, bad_endpoint}
    end;
parse_endpoint(_) ->
    {error, bad_endpoint}.

parse_host("localhost", Port) ->
    {ok, {"localhost", Port}};
parse_host(HostStr, Port) ->
    case inet:parse_address(HostStr) of
        {ok, Addr} ->
            case is_loopback(Addr) of
                true -> {ok, {Addr, Port}};
                false -> {error, not_loopback}
            end;
        {error, einval} ->
            {error, not_loopback}
    end.

is_loopback({127, _, _, _}) -> true;
is_loopback({0, 0, 0, 0, 0, 0, 0, 1}) -> true;
is_loopback(_) -> false.

meta() ->
    [{async, true}, {type, raw}].

start_link(Name, Opts) ->
    gen_server:start_link({local, Name}, ?MODULE, Opts, []).

init(Opts) ->
    {Host, Port} = proplists:get_value(endpoint, Opts),
    self() ! connect,
    {ok, #state{vm = proplists:get_value(vm, Opts),
                host = Host, port = Port}}.

handle_call(sync, _From, State) ->
    %% Everything cast to us before this call has already been written to the
    %% socket, there is nothing left to flush.
    {reply, ok, State};

handle_call({raw_log, Info, Msg}, _From, State) ->
    {reply, ok, log(Info, Msg, State)};

handle_call(_Request, _From, State) ->
    {reply, ok, State}.

handle_cast({raw_log, Info, Msg}, State) ->
    {noreply, log(Info, Msg, State)};

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(connect, #state{socket = undefined} = State) ->
    {noreply, try_connect(State)};

handle_info({tcp, Socket, Line}, #state{socket = Socket} = State) ->
    ok = inet:setopts(Socket, [{active, once}]),
    {noreply, handle_command(Line, State)};

handle_info({tcp_closed, Socket}, #state{socket = Socket} = State) ->
    {noreply, reconnect_later(close(State))};

handle_info({tcp_error, Socket, _Reason}, #state{socket = Socket} = State) ->
    {noreply, reconnect_later(close(State))};

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    close(State),
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

%% Because the sink is asynchronous the logging process is never blocked by us,
%% and because we write in the order we are cast to, the collector sees entries
%% in logging order.
log(Info, Msg, #state{seq = Seq} = State) ->
    NewSeq = Seq + 1,
    send(encode_entry(NewSeq, Info, Msg), State#state{seq = NewSeq}).

send(Line, #state{socket = undefined} = State) ->
    buffer(Line, State);
send(Line, #state{socket = Socket} = State) ->
    case gen_tcp:send(Socket, Line) of
        ok ->
            State;
        {error, _Reason} ->
            buffer(Line, reconnect_later(close(State)))
    end.

buffer(Line, #state{pending = Pending, pending_num = Num,
                    pending_bytes = Bytes, seq = Seq} = State) ->
    Size = iolist_size(Line),
    case Num >= ?MAX_PENDING orelse Bytes + Size > ?MAX_PENDING_BYTES of
        true ->
            drop(State);
        false ->
            State#state{pending = [Line | Pending], pending_num = Num + 1,
                        pending_bytes = Bytes + Size, dropped_since = Seq}
    end.

%% dropped_since is maintained by buffer/2: it is the last entry that did make
%% it into the buffer, so the gap record says what the collector is missing.
drop(#state{dropped = Dropped} = State) ->
    State#state{dropped = Dropped + 1}.

try_connect(#state{host = Host, port = Port} = State) ->
    Opts = [binary, {packet, line}, {active, once}, {nodelay, true},
            {send_timeout, ?SEND_TIMEOUT_MS}, {send_timeout_close, true}],
    case gen_tcp:connect(Host, Port, Opts, ?CONNECT_TIMEOUT_MS) of
        {ok, Socket} ->
            WithHello = send(hello_line(State), State#state{socket = Socket}),
            maybe_send_gap(flush_pending(WithHello));
        {error, _Reason} ->
            reconnect_later(State)
    end.

flush_pending(#state{pending = []} = State) ->
    State;
flush_pending(#state{pending = Pending} = State) ->
    lists:foldl(fun send/2, State#state{pending = [], pending_num = 0,
                                        pending_bytes = 0},
                lists:reverse(Pending)).

maybe_send_gap(#state{dropped = 0} = State) ->
    State;
maybe_send_gap(#state{dropped = Dropped, dropped_since = Since} = State) ->
    send(gap_line(Dropped, Since),
         State#state{dropped = 0, dropped_since = 0}).

reconnect_later(State) ->
    erlang:send_after(?CONNECT_RETRY_MS, self(), connect),
    State.

close(#state{socket = undefined} = State) ->
    State;
close(#state{socket = Socket} = State) ->
    catch gen_tcp:close(Socket),
    State#state{socket = undefined}.

handle_command(<<"ping ", Rest/binary>>, #state{seq = Seq} = State) ->
    Token = string:trim(Rest, trailing, "\r\n"),
    send(encode(#{pong => to_utf8(Token), seq => Seq}), State);
handle_command(_Line, State) ->
    State.

%% The REST port is what identifies the node to the harness: it is unique per
%% node, both VMs have it in the ns_server environment, and unlike the node name
%% it is already known before the node is renamed.
hello_line(#state{vm = Vm, seq = Seq}) ->
    encode(#{hello => #{proto => ?PROTO_VERSION, vm => Vm, node => node(),
                        rest_port => rest_port(), seq => Seq}}).

gap_line(Dropped, Since) ->
    encode(#{gap => #{dropped => Dropped, since_seq => Since}}).

encode_entry(Seq, #log_info{logger = Logger, loglevel = LogLevel,
                            module = Module, function = Function, line = Line,
                            time = Time, pid = Pid, registered_name = RegName,
                            node = Node}, Msg) ->
    encode(#{seq => Seq,
             ts => timestamp_ms(Time),
             logger => Logger,
             severity => LogLevel,
             node => Node,
             pid => list_to_binary(pid_to_list(Pid)),
             reg_name => reg_name(RegName),
             module => Module,
             function => Function,
             line => Line,
             msg => to_utf8(Msg)}).

%% json:encode/1 turns atoms into strings and 'null' into null, but it rejects
%% anything that is not valid UTF-8, so every free-form value goes through
%% to_utf8/1 first.
encode(Term) ->
    [json:encode(Term), $\n].

reg_name(undefined) ->
    null;
reg_name(RegName) ->
    RegName.

timestamp_ms({Mega, Sec, Micro}) ->
    (Mega * 1000000 + Sec) * 1000 + Micro div 1000.

rest_port() ->
    case application:get_env(ns_server, rest_port) of
        {ok, Port} when is_integer(Port) -> Port;
        _ -> null
    end.

%% A log message is whatever the caller passed to io_lib:format/2, so it can be
%% a deep list of codepoints, a binary that is not valid UTF-8, or both; ale
%% itself has to do this dance before writing to a file.
to_utf8(Data) ->
    case unicode:characters_to_binary(Data) of
        Bin when is_binary(Bin) ->
            Bin;
        _ ->
            case unicode:characters_to_binary(Data, latin1) of
                Bin when is_binary(Bin) -> Bin;
                _ -> <<"...unprintable message">>
            end
    end.

-ifdef(TEST).

parse_endpoint_test() ->
    ?assertEqual({ok, {{127, 0, 0, 1}, 9999}},
                 parse_endpoint("127.0.0.1:9999")),
    ?assertEqual({ok, {{0, 0, 0, 0, 0, 0, 0, 1}, 9999}},
                 parse_endpoint("[::1]:9999")),
    ?assertEqual({ok, {"localhost", 1}}, parse_endpoint(<<"localhost:1">>)),
    ?assertEqual({error, not_loopback}, parse_endpoint("10.0.0.1:9999")),
    ?assertEqual({error, not_loopback}, parse_endpoint("example.com:9999")),
    ?assertEqual({error, bad_port}, parse_endpoint("127.0.0.1:0")),
    ?assertEqual({error, bad_port}, parse_endpoint("127.0.0.1:99999")),
    ?assertEqual({error, bad_port}, parse_endpoint("127.0.0.1:x")),
    ?assertEqual({error, bad_endpoint}, parse_endpoint("127.0.0.1")),
    ?assertEqual({error, bad_endpoint}, parse_endpoint(9999)).

to_utf8_test() ->
    ?assertEqual(<<"plain">>, to_utf8("plain")),
    %% valid utf-8 is passed through, invalid is not fatal
    ?assertEqual(<<16#c3, 16#a9>>, to_utf8("é")),
    ?assertEqual(<<16#c3, 16#bf>>, to_utf8(<<16#ff>>)),
    %% a deep chardata list, which is what io_lib:format/2 returns
    ?assertEqual(<<"ab1">>, to_utf8(["a", [<<"b">>, "1"]])).

decode_line(Line) ->
    Bin = iolist_to_binary(Line),
    Size = byte_size(Bin) - 1,
    %% every record is exactly one line, whatever the message contained
    <<Body:Size/binary, $\n>> = Bin,
    json:decode(Body).

encode_entry_test() ->
    Info = #log_info{logger = ns_server, loglevel = warn, module = cb_crl,
                     function = apply_policy, line = 432,
                     time = {1785, 366312, 854000},
                     pid = list_to_pid("<0.7.0>"),
                     registered_name = undefined, node = 'n_0@127.0.0.1'},
    ?assertEqual(#{<<"seq">> => 1, <<"ts">> => 1785366312854,
                   <<"logger">> => <<"ns_server">>,
                   <<"severity">> => <<"warn">>,
                   <<"node">> => <<"n_0@127.0.0.1">>,
                   <<"pid">> => <<"<0.7.0>">>,
                   <<"reg_name">> => null,
                   <<"module">> => <<"cb_crl">>,
                   <<"function">> => <<"apply_policy">>,
                   <<"line">> => 432,
                   <<"msg">> => <<"hi \"you\"">>},
                 decode_line(encode_entry(1, Info, "hi \"you\""))),

    Multi = decode_line(
              encode_entry(2, Info#log_info{registered_name = ns_config},
                           ["multi\nline ", <<16#ff>>])),
    ?assertEqual(<<"ns_config">>, maps:get(<<"reg_name">>, Multi)),
    ?assertEqual(<<"multi\nline ", 16#c3, 16#bf>>, maps:get(<<"msg">>, Multi)).

gap_line_test() ->
    ?assertEqual(#{<<"gap">> => #{<<"dropped">> => 3, <<"since_seq">> => 12}},
                 decode_line(gap_line(3, 12))).

-endif.

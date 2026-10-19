%% @author Couchbase <info@couchbase.com>
%% @copyright 2018-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.
%%
%% @doc handlers for audit related REST API's

-module(menelaus_web_audit).

-include_lib("ns_common/include/cut.hrl").
-include("ns_common.hrl").

-export([handle_get/1,
         handle_post/1,
         handle_get_descriptors/1,
         handle_get_non_filterable_descriptors/1]).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").
-endif.

handle_get(Req) ->
    menelaus_util:assert_is_enterprise(),

    Props = pre_process_get(ns_audit_cfg:get_global()),

    Json =
        lists:filtermap(fun ({K, V}) ->
                                case key_config_to_api(K) of
                                    undefined ->
                                        false;
                                    ApiK ->
                                        {true,
                                         {ApiK, (jsonifier(K))(V)}}
                                end
                        end, Props),

    menelaus_util:reply_json(Req, {Json}).

handle_post(Req) ->
    menelaus_util:assert_is_enterprise(),

    Config = ns_config:get(),
    {OldSettings, _} = ns_audit_cfg:read_config(Config),
    validator:handle(
      fun (Values) ->
              NewKVs = [{key_api_to_config(ApiK), V} ||
                        {ApiK, V} <- pre_process_post(Config, Values)],
              NewSettings = misc:update_proplist(OldSettings, NewKVs),
              case proplists:get_bool(auditd_enabled, NewSettings) of
                  true ->
                      ns_audit_cfg:sync_set_global(NewKVs),
                      ns_audit:modify_audit_settings(Req, NewKVs,
                                                     OldSettings);
                  false ->
                      ns_audit:modify_audit_settings(Req, NewKVs,
                                                     OldSettings),
                      ns_audit_cfg:sync_set_global(NewKVs)
              end,
              menelaus_util:reply(Req, 200)
      end, Req, form, validators(Config)).

%% Config profiles may relabel audit event descriptors, e.g. Enterprise
%% Analytics names event 8267 after its own service:
%%
%%   {audit_descriptor_labels,
%%    [{8267, [{name, <<"modify Operational Insights settings">>},
%%             {description,
%%              <<"Operational Insights settings were modified">>}]}]}.
%%
%% Only name and description are overridable, and only for ids the profile
%% names; an id the profile does not name, or a key it omits, keeps what the
%% descriptor file supplied.
%%
%% This is applied where descriptors are served rather than where they are
%% read, for two reasons.  read_descriptors/0 feeds upgrade_descriptors/0,
%% which writes audit_descriptors into ns_config, so overriding at read time
%% would persist one product's labels into replicated cluster config.  And
%% these labels track prod_name, which is node-local, so a node should serve
%% the labels of the package it is running.
%%
%% The event id is unaffected.  It is what ns_audit:put/3 emits and what an
%% audit consumer keys on; only the descriptor listing changes.
-spec relabel_descriptor(term(), [{atom(), term()}]) -> [{atom(), term()}].
relabel_descriptor(Id, Props) ->
    case config_profile:search(audit_descriptor_labels, []) of
        [] ->
            Props;
        Labels ->
            case lists:keyfind(Id, 1, Labels) of
                {_, Overrides} ->
                    lists:foldl(
                      fun ({Key, Value}, Acc) ->
                              lists:keystore(Key, 1, Acc, {Key, Value})
                      end, Props, Overrides);
                false ->
                    Props
            end
    end.

reply_with_json_audit_descriptors(Req, Descriptors) ->
    Json =
        lists:map(
          fun ({Id, Props0}) ->
                  Props = relabel_descriptor(Id, Props0),
                  {[{id, Id},
                    {name, proplists:get_value(name, Props)},
                    {module, proplists:get_value(module, Props)},
                    {description, proplists:get_value(description, Props)}]}
          end, Descriptors),
    menelaus_util:reply_json(Req, Json).

handle_get_non_filterable_descriptors(Req) ->
    menelaus_util:assert_is_enterprise(),
    Descriptors = ns_audit_cfg:get_non_filterable_descriptors(),
    reply_with_json_audit_descriptors(Req, Descriptors).

handle_get_descriptors(Req) ->
    menelaus_util:assert_is_enterprise(),
    Descriptors = ns_audit_cfg:get_descriptors(ns_config:latest()),
    reply_with_json_audit_descriptors(Req, Descriptors).

audit_user_exists({_, ExtOrUnknown}) when ExtOrUnknown =:= external
                                          orelse ExtOrUnknown =:= unknown ->
    %% Allow any external user (or unknown) to be specified as "disabled user",
    %% since external users might not exist in CB users database and still be
    %% able to perform auditable actions
    true;
audit_user_exists({_, bad_domain}) ->
    false;
audit_user_exists(Identity) ->
    SpecIds = [{N, local} || N <- memcached_permissions:spec_users()],
    menelaus_users:user_exists(Identity) orelse lists:member(Identity, SpecIds).

jsonifier(Key) when Key =:= disabled_users; Key =:= enabled_users ->
    fun (UList) ->
            [{[{name, list_to_binary(N)}, {domain, D}]} ||
                 {N, D} = Identity <- UList,
                 audit_user_exists(Identity)]
    end;
jsonifier(uid) ->
    fun list_to_binary/1;
jsonifier(Key) ->
    ns_audit_cfg:jsonifier(Key).

key_api_to_config(auditdEnabled) ->
    auditd_enabled;
key_api_to_config(rotateInterval) ->
    rotate_interval;
key_api_to_config(rotateSize) ->
    rotate_size;
key_api_to_config(logPath) ->
    log_path;
key_api_to_config(disabledUsers) ->
    disabled_users;
key_api_to_config(enabledUsers) ->
    enabled_users;
key_api_to_config(userFilterMode) ->
    user_filter_mode;
key_api_to_config(pruneAge) ->
    prune_age;
key_api_to_config(X) when is_atom(X) ->
    X.

key_config_to_api(auditd_enabled) ->
    auditdEnabled;
key_config_to_api(rotate_interval) ->
    rotateInterval;
key_config_to_api(rotate_size) ->
    rotateSize;
key_config_to_api(log_path) ->
    logPath;
key_config_to_api(actually_disabled) ->
    disabled;
key_config_to_api(disabled_users) ->
    disabledUsers;
key_config_to_api(enabled_users) ->
    enabledUsers;
key_config_to_api(user_filter_mode) ->
    userFilterMode;
key_config_to_api(uid) ->
    uid;
key_config_to_api(prune_age) ->
    pruneAge;
key_config_to_api(_) ->
    undefined.

pre_process_get(Props) ->
    Enabled = proplists:get_value(enabled, Props),
    Disabled = proplists:get_value(disabled, Props),
    Descriptors = ns_audit_cfg:get_descriptors(ns_config:latest()),

    %% though POST API stores all configurable events as either enabled
    %% or disabled, we anticipate that the list of configurable events
    %% might change
    ActuallyDisabled =
        lists:filtermap(
          fun ({Id, P}) ->
                  case ns_audit_cfg:event_enabled(
                         Id, Enabled, Disabled,
                         proplists:get_value(enabled, P)) of
                      true ->
                          false;
                      false ->
                          {true, Id}
                  end
          end, Descriptors),

    Defaults = [KV || cluster_compat_mode:is_cluster_ponyo(),
                      KV <- [{user_filter_mode, exclude},
                             {enabled_users, []}]],
    [{actually_disabled, ActuallyDisabled} |
     misc:update_proplist(Defaults, Props)].

pre_process_post(Config, Props0) ->
    Props = set_user_filter(stored_user_filter_mode(Config), Props0),
    case proplists:get_value(disabled, Props) of
        undefined ->
            Props;
        Disabled ->
            Descriptors =
            ns_audit_cfg:get_descriptors(Config),

            %% all configurable events are stored either in enabled or
            %% disabled list, to reduce an element of surprise in case
            %% if the defaults will change after the upgrade
            Enabled = [Id || {Id, _} <- Descriptors] -- Disabled,
            misc:update_proplist(Props,
                                 [{enabled, Enabled},
                                  {disabled, lists:sort(Disabled)}])
    end.

%% A request that touches the user filter stores the mode it was validated
%% against and clears the list that mode ignores, so the stored settings stay
%% consistent even if two requests race. query and couchdb filter at source on
%% disabledUsers without knowing the mode, so it must be empty in include mode.
set_user_filter(StoredMode, Props) ->
    Touched = lists:any(proplists:is_defined(_, Props),
                        [userFilterMode, enabledUsers, disabledUsers]),
    case cluster_compat_mode:is_cluster_ponyo() of
        false ->
            %% The validators let through only the defaults, which UI and CLI
            %% can send whatever the cluster version. Not storing them keeps
            %% them out of GET until the cluster is upgraded.
            proplists:delete(userFilterMode,
                             proplists:delete(enabledUsers, Props));
        true when Touched ->
            Mode = proplists:get_value(userFilterMode, Props, StoredMode),
            misc:update_proplist(Props, [{userFilterMode, Mode},
                                         {ignored_users(Mode), []}]);
        true ->
            Props
    end.

stored_user_filter_mode(Config) ->
    {Settings, _} = ns_audit_cfg:read_config(Config),
    proplists:get_value(user_filter_mode, Settings, exclude).

ignored_users(include) ->
    disabledUsers;
ignored_users(exclude) ->
    enabledUsers.

validate_events(Name, Descriptors, State) ->
    validator:validate(
      fun (Value) ->
              Events = string:tokens(Value, ","),
              IntEvents = [(catch list_to_integer(E)) || E <- Events],
              case lists:all(fun is_integer/1, IntEvents) of
                  true ->
                      case lists:filter(orddict:is_key(_, Descriptors),
                                        IntEvents) of
                          IntEvents ->
                              {value, IntEvents};
                          Other ->
                              BadEvents =
                                  string:join(
                                    [integer_to_list(E) ||
                                        E <- IntEvents -- Other], ","),
                              {error,
                               io_lib:format(
                                 "Following events are either unknown or not "
                                 "modifiable: ~s", [BadEvents])}
                      end;
                  false ->
                      {error, "All event id's must be integers"}
              end
      end, Name, State).

validate_users(Name, State) ->
    validator:validate(
      fun (Value) ->
              Users = [string:trim(N) || N <- string:tokens(Value, ",")],
              UsersParsed = [{U, string:tokens(U, "/")} || U <- Users],
              UsersFound =
                  lists:map(
                    fun ({U, [N, S]}) ->
                            Identity = {N, domain_to_atom(S)},
                            case audit_user_exists(Identity) of
                                true ->
                                    Identity;
                                false ->
                                    {error, U}
                            end;
                        ({U, _}) ->
                            {error, U}
                    end, UsersParsed),
              case [E || {error, E} <- UsersFound] of
                  [] ->
                      {value, UsersFound};
                  BadUsers ->
                      {error,
                       "Unrecognized users: " ++ string:join(BadUsers, ",")}
              end
      end, Name, State).

validate_user_filter_mode(State0) ->
    State = validator:convert(
              userFilterMode, fun list_to_existing_atom/1,
              validator:one_of(userFilterMode, [include, exclude], State0)),
    case cluster_compat_mode:is_cluster_ponyo() of
        true ->
            State;
        false ->
            %% UI and CLI may send the default whatever the cluster version
            validator:validate(
              fun (exclude) ->
                      ok;
                  (include) ->
                      {error, "userFilterMode cannot be include until the "
                       "cluster is fully upgraded"}
              end, userFilterMode, State)
    end.

validate_enabled_users(State) ->
    case cluster_compat_mode:is_cluster_ponyo() of
        true ->
            validate_users(enabledUsers, State);
        false ->
            %% UI and CLI may send an empty list whatever the cluster version
            validator:validate(
              fun ("") ->
                      ok;
                  (_) ->
                      {error, "enabledUsers cannot be set until the cluster "
                       "is fully upgraded"}
              end, enabledUsers, State)
    end.

%% Users in the list the mode ignores would have no effect, so they are
%% rejected rather than silently dropped
validate_ignored_users(StoredMode, State) ->
    Mode = case validator:get_value(userFilterMode, State) of
               undefined ->
                   StoredMode;
               M ->
                   M
           end,
    Ignored = ignored_users(Mode),
    validator:validate(
      fun ([]) ->
              ok;
          (_) ->
              {error, io_lib:format("~s cannot be set when userFilterMode is "
                                    "~s", [Ignored, Mode])}
      end, Ignored, State).

known_domains() ->
    ["local", "external", "unknown"].

domain_to_atom(Domain) ->
    case lists:member(Domain, known_domains()) of
        true ->
            list_to_atom(Domain);
        false ->
            bad_domain
    end.

validators(Config) ->
    Descriptors = orddict:from_list(ns_audit_cfg:get_descriptors(Config)),
    [validator:has_params(_),
     validator:boolean(auditdEnabled, _),
     validator:dir(logPath, _),
     validator:integer(rotateInterval, _),
     validator:range(
       rotateInterval, 15*60, 60*60*24*7,
       ?cut("The value must be in range from 15 minutes to 7 days"), _),
     validator:validate(
       fun (Value) ->
               case Value rem 60 of
                   0 ->
                       ok;
                   _ ->
                       {error, "Value must not be a fraction of minute"}
               end
       end, rotateInterval, _),
     validator:integer(rotateSize, 1024*1024, 500*1024*1024, _),
     validate_events(disabled, Descriptors, _),
     validate_user_filter_mode(_),
     validate_users(disabledUsers, _),
     validate_enabled_users(_),
     validate_ignored_users(stored_user_filter_mode(Config), _),
     validator:integer(pruneAge, 0, ?MAX_32BIT_SIGNED_INT div 60, _),
     validator:no_duplicate_keys(_),
     validator:unsupported(_)].

-ifdef(TEST).
relabel_descriptor_test() ->
    Props = [{name, <<"modify analytics settings">>},
             {description, <<"Analytics service settings were modified">>},
             {enabled, true},
             {module, analytics}],
    SetProfile =
        fun (Extra) ->
                meck:expect(config_profile, get,
                            fun () ->
                                    ?DEFAULT_EMPTY_PROFILE_FOR_TESTS ++ Extra
                            end)
        end,
    try
        meck:new(config_profile, [passthrough]),

        %% Declaring no labels leaves every descriptor alone.
        SetProfile([]),
        ?assertEqual(Props, relabel_descriptor(8267, Props)),

        Name = <<"modify Operational Insights settings">>,
        SetProfile([{audit_descriptor_labels, [{8267, [{name, Name}]}]}]),

        %% A named id takes the override, and only for the keys it supplies.
        Relabelled = relabel_descriptor(8267, Props),
        ?assertEqual(Name, proplists:get_value(name, Relabelled)),
        ?assertEqual(proplists:get_value(description, Props),
                     proplists:get_value(description, Relabelled)),
        ?assertEqual(analytics, proplists:get_value(module, Relabelled)),

        %% An id the profile does not name is untouched.
        ?assertEqual(Props, relabel_descriptor(8266, Props))
    after
        meck:unload(config_profile)
    end.

set_ponyo(IsPonyo) ->
    meck:expect(cluster_compat_mode, is_cluster_ponyo, fun () -> IsPonyo end).

set_user_filter_test() ->
    Alice = {"alice", local},
    Bob = {"bob", local},
    Set = fun (Stored, Props) -> lists:sort(set_user_filter(Stored, Props)) end,
    try
        meck:new(cluster_compat_mode, [passthrough]),
        set_ponyo(true),
        ?assertEqual([{rotateSize, 1}], Set(include, [{rotateSize, 1}])),
        ?assertEqual([{disabledUsers, []}, {enabledUsers, [Alice]},
                      {userFilterMode, include}],
                     Set(include, [{enabledUsers, [Alice]}])),
        ?assertEqual([{disabledUsers, [Bob]}, {enabledUsers, []},
                      {userFilterMode, exclude}],
                     Set(exclude, [{disabledUsers, [Bob]}])),
        ?assertEqual([{enabledUsers, []}, {userFilterMode, exclude}],
                     Set(include, [{userFilterMode, exclude}])),
        ?assertEqual([{disabledUsers, []}, {userFilterMode, include}],
                     Set(exclude, [{userFilterMode, include}])),

        set_ponyo(false),
        ?assertEqual([{disabledUsers, [Bob]}],
                     Set(exclude, [{userFilterMode, exclude},
                                   {enabledUsers, ""},
                                   {disabledUsers, [Bob]}]))
    after
        meck:unload(cluster_compat_mode)
    end.

validate_user_filter_test() ->
    %% External users aren't looked up, so no user storage is needed
    Validate =
        fun (Stored, Props) ->
                validator:handle_proplist(
                  Props, [validate_user_filter_mode(_),
                          validate_users(disabledUsers, _),
                          validate_enabled_users(_),
                          validate_ignored_users(Stored, _)])
        end,
    Bob = {"disabledUsers", "bob/external"},
    Alice = {"enabledUsers", "alice/external"},
    try
        meck:new(cluster_compat_mode, [passthrough]),
        set_ponyo(true),
        ?assertEqual({ok, [{userFilterMode, include}]},
                     Validate(exclude, [{"userFilterMode", "include"}])),
        ?assertMatch({error, [{"userFilterMode", _}]},
                     Validate(exclude, [{"userFilterMode", "allow"}])),
        ?assertMatch({ok, _}, Validate(include, [Alice])),
        ?assertMatch({error, [{"enabledUsers", _}]},
                     Validate(exclude, [Alice])),
        ?assertMatch({error, [{"disabledUsers", _}]},
                     Validate(include, [Bob])),
        ?assertMatch({ok, _},
                     Validate(include, [{"userFilterMode", "exclude"}, Bob])),
        ?assertMatch({ok, _},
                     Validate(exclude, [{"userFilterMode", "include"}, Alice,
                                        {"disabledUsers", ""}])),

        set_ponyo(false),
        ?assertEqual({ok, [{userFilterMode, exclude}, {enabledUsers, ""}]},
                     Validate(exclude, [{"userFilterMode", "exclude"},
                                        {"enabledUsers", ""}])),
        ?assertMatch({error, [{"userFilterMode", _}]},
                     Validate(exclude, [{"userFilterMode", "include"}])),
        ?assertMatch({error, [{"enabledUsers", _}]},
                     Validate(exclude, [Alice]))
    after
        meck:unload(cluster_compat_mode)
    end.
-endif.

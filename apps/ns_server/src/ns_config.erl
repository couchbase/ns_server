% Copyright (c) 2009-2019, Couchbase, Inc.
% Copyright (c) 2008, Cliff Moon
% Copyright (c) 2008, Powerset, Inc
%
% Use of this software is governed by a BSD-style license that can be
% found in licenses/BSD-moon.txt.
%
% Original Author: Cliff Moon
%
% But very very heavily mutated by Couchbase and couchbase since
% then. All bugs are couchbase's.

-module(ns_config).

-behaviour(gen_server).

-include("ns_common.hrl").
-include_lib("ns_common/include/cut.hrl").

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").
-include("ns_test.hrl").
-endif.

-define(DEFAULT_TIMEOUT, 15000).
-define(TERMINATE_SAVE_TIMEOUT, 10000).
-define(UPGRADE_TIMEOUT, ?get_timeout(upgrade, 240000)).

-export([uuid/1,
         start_link/2, start_link/1,
         sync/0,
         get/0, get/1,
         set/2, set/1,
         cas_remote_config/3,
         set_initial/2,
         update/1, update_with_vclocks/1, update_with_vclocks/2,
         update_key/2, update_key/3,
         update_sub_key/3, update_if_unchanged/3, set_sub/2,
         search_node/4, search_node/3, search_node/2, search_node/1,
         search_node_prop/3, search_node_prop/4,
         search_node_prop/5,
         search/3, search/2, search/1,
         search_prop/3, search_prop/4,
         search_raw/2,
         search_with_vclock/2,
         run_txn/1, run_txn_with_config/2,
         clear/1,
         merge_kv_pairs/3,
         diff_dynamic_config/2,
         sync_announcements/0,
         get_kv_list/0, get_kv_list/1, get_kv_list_with_config/1,
         get_kv_map/0, get_kv_map/1,
         upgrade_config_explicitly/1, config_version_token/0,
         fold/3, read_key_fast/2, get_timeout/2,
         delete/1,
         regenerate_node_uuid/0,
         get_node_uuid_map/1,
         strip_metadata/1, extract_vclock/1, build_vclock/2,
         latest/0,
         merge_dynamic_and_static/0,
         search_node_with_default/2,
         search_node_with_default/3,
         search_node_with_default/4,
         reload/0,
         get_key_ids_in_use/0,
         config_upgrade_to_85/1,
         remove_nodes_config_keys/3,
         ensure_config_is_map/1,
         ensure_config_is_list/1]).

-export([compute_global_rev_pre_85/1,
         compute_global_rev/1]).

-export_type([config_version_token/0]).

-type config_version_token() ::
        {[{changes_counter, integer()}], pid() | undefined}.

-export([save_config_sync/3, do_not_save_config/2]).

% Exported for tests only
-ifdef(TEST).
-export([save_file/3, load_config/4,
         load_file/3, send_config/3,
         test_setup/1, upgrade_config/2,
         do_announce_changes/1,
         set_config_dynamic/2]).
-export([mock_tombstone_agent/0, unmock_tombstone_agent/0]).
-endif.

% A static config file is often hand edited.
% potentially with in-line manual comments.
%
% A dynamic config file is system generated and modified,
% such as due to changes from UI/admin-screen operations, or
% nodes getting added/removed, and gossiping about config
% information.
%
-include("ns_config.hrl").

%% gen_server callbacks

-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-export([stop/0, resave/0, resave/1, reannounce/0]).

%% state sanitization
-export([format_status/1]).

format_status(#{state := State}) ->
    #{state => ns_config_log:sanitize(State)}.

%% API

uuid(#config{uuid = UUID}) ->
    UUID.

start_link(Full) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, Full, []).

start_link(ConfigPath, PolicyMod) -> start_link([ConfigPath, PolicyMod]).

stop()       -> gen_server:cast(?MODULE, stop).
resave()     -> gen_server:call(?MODULE, resave).
resave(Timeout) -> gen_server:call(?MODULE, resave, Timeout).
reannounce() -> gen_server:call(?MODULE, reannounce).

sync() ->
    gen_server:call(?MODULE, sync, ?DEFAULT_TIMEOUT).

% ----------------------------------------

% Set & get configuration KVList, or [{Key, Val}*].
%
% ----------------------------------------

%% Set a value that will be overridden by any merged config
set_initial(Key, Value) ->
    ok = update_with_changes(
        fun (Config, _) ->
                {#{Key => Value}, Config#{Key => Value}}
        end).

%% updates KVMap with {Key, Value}
update_config_key(Key, Value, KVMap, UUID) when is_map(KVMap) ->
    case maps:find(Key, KVMap) of
        error ->
            KVMap#{Key => attach_vclock(Value, UUID)};
        {ok, OldValue} ->
            case strip_metadata(OldValue) =:= strip_metadata(Value) of
                true ->
                    KVMap;
                false ->
                    KVMap#{Key => increment_vclock(Value, OldValue, UUID)}
            end
    end.

%% Replaces config key-value pairs by NewConfig if they're still equal
%% to OldConfig. Returns true on success.
cas_remote_config(NewConfig, TouchedKeys, OldConfig) ->
    gen_server:call(?MODULE, {cas_config, NewConfig, TouchedKeys, OldConfig, remote}).

cas_local_config(NewConfig, OldConfig) ->
    gen_server:call(?MODULE, {cas_config, NewConfig, [], OldConfig, local}).

set(Key, Value) ->
    ok = update_with_changes(
        fun (Config, UUID) ->
             NewMap =
                 update_config_key(Key, Value, Config, UUID),
             {#{Key => maps:get(Key, NewMap)}, NewMap}
        end).

%% gets current config. Runs Body on it to get new config, then tries
%% to cas new config returning retry_needed if it fails
-spec run_txn(fun((ConfigKVMap :: map(),
                   UpdateFn :: fun((Key :: term(), Value :: term(),
                                    Cfg :: map()) -> NewConfig :: map()))
                  -> {commit, ConfigKVMap :: map()} |
                     {commit, ConfigKVMap :: map(), term()} |
                     {abort, any()})) ->
                     run_txn_return().
run_txn(Body) ->
    run_txn_loop(Body, 10).

run_txn_with_config(Config, Body) ->
    run_txn_iter(Config, Body).

run_txn_iter(FullConfig, Body) ->
    UUID = uuid(FullConfig),
    Cfg = get_kv_map(FullConfig),

    SetFun = fun (Key, Value, Config) ->
                     run_txn_set(Key, Value, Config, UUID)
             end,

    case Body(Cfg, SetFun) of
        {commit, NewCfg} when is_map(NewCfg) ->
            case cas_local_config(NewCfg, Cfg) of
                true -> {commit, NewCfg};
                false -> retry_needed
            end;
        {commit, NewCfg, Extra} when is_map(NewCfg) ->
            case cas_local_config(NewCfg, Cfg) of
                true -> {commit, NewCfg, Extra};
                false -> retry_needed
            end;
        {abort, _} = AbortRV ->
            AbortRV
    end.

run_txn_loop(_Body, 0) ->
    retry_needed;
run_txn_loop(Body, RetriesLeft) ->
    FullConfig = ns_config:get(),
    case run_txn_iter(FullConfig, Body) of
        retry_needed ->
            run_txn_loop(Body, RetriesLeft -1);
        Other ->
            Other
    end.

run_txn_set(Key, Value, KVMap, UUID) ->
    update_config_key(Key, Value, KVMap, UUID).

%% Updates Config with list of {Key, Value} pairs.
%% Returns pair: {NewPairs, NewConfig}, where NewPairs is a map of
%% updated KV pairs (with updated vclocks, if needed).
%%
%% Last parameter is the accumulator for NewPairs
set_kvlist([], KVMap, _UUID, PairsAcc) ->
    {PairsAcc, KVMap};
set_kvlist([{Key, Value} | Rest], KVMap, UUID, PairsAcc) ->
    NewMap = update_config_key(Key, Value, KVMap, UUID),
    set_kvlist(Rest, NewMap, UUID, PairsAcc#{Key => maps:get(Key, NewMap)}).

set([]) ->
    ok;
set(KVList) when is_list(KVList) ->
    ok = update_with_changes(
        fun (Config, UUID) ->
                set_kvlist(KVList, Config, UUID, #{})
        end).

delete(Keys) when is_list(Keys) ->
    set([{K, ?DELETED_MARKER} || K <- Keys]);
delete(Key) ->
    delete([Key]).

regenerate_node_uuid() ->
    gen_server:call(?MODULE, regenerate_node_uuid).

get_node_uuid_map(Config) ->
    fold(
      fun (Key, Value, Acc) ->
              case Key of
                  {node, Node, uuid} ->
                      dict:store(Node, Value, Acc);
                  _ ->
                      Acc
              end
      end, dict:new(), Config).


%% update config by applying Fun to it. Fun should return a pair
%% {NewPairs, NewConfig} where NewConfig is new config and NewPairs is
%% map of changed pairs. That map of changed pairs is announced via
%% ns_config_events.
update_with_changes(Fun) ->
    gen_server:call(?MODULE, {update_with_changes, Fun}).

%% updates config by applying Fun to every {Key, Value} pair. Fun should
%% return either new pair or one of deletion markers. In the former case the
%% pair is replaced with it's new value. In the latter case depending on the
%% marker the pair is either completely or softly removed from config.
%%
%% The order in which function is called on the kv pairs is undefined. If the
%% function renames certain key to the one that is already present in the
%% config, then the it will be overwritten and the function won't be called on
%% the overwritten key/value pair. This means that caller is not able to do
%% things like swapping two values using this primitive.
%%
%% Function returns a pair {NewPairs, NewConfig} where NewConfig is
%% new config and NewPairs is a map of changed pairs.
do_update_rec(Fun, Acc, KVMap, UUID) when is_map(KVMap) ->
    do_update_rec(Fun, Acc, maps:keys(KVMap), KVMap, UUID, #{}, #{}, []).

do_update_rec(_Fun, Acc, [], _Rest, _UUID, NewConfig, NewPairs, Erased) ->
    {NewPairs, Erased, NewConfig, Acc};
do_update_rec(Fun, Acc, [Key | Keys], Rest, UUID, NewConfig, NewPairs, Erased)
  when not is_map_key(Key, Rest) ->
    %% key was renamed over by an earlier pair, so Fun must not see it
    do_update_rec(Fun, Acc, Keys, Rest, UUID, NewConfig, NewPairs, Erased);
do_update_rec(Fun, Acc, [Key | Keys], Rest, UUID, NewConfig, NewPairs,
              Erased) ->
    Value = maps:get(Key, Rest),
    {Action, NewAcc} =
        Fun(Key, strip_metadata(Value), extract_vclock(Value), Acc),

    case Action of
        skip ->
            do_update_rec(Fun, NewAcc, Keys, Rest, UUID,
                          NewConfig#{Key => Value}, NewPairs, Erased);
        erase ->
            do_update_rec(Fun, NewAcc, Keys, Rest, UUID,
                          NewConfig, NewPairs, [Key | Erased]);
        delete ->
            NewValue = increment_vclock(?DELETED_MARKER, Value, UUID),
            do_update_rec(Fun, NewAcc, Keys, Rest, UUID,
                          NewConfig#{Key => NewValue},
                          NewPairs#{Key => NewValue}, Erased);
        {update, {NewKey, NewValue}} ->
            NewPair = {NewKey, increment_vclock(NewValue, Value, UUID)},
            do_update(Fun, NewAcc, Keys, Rest, UUID,
                      NewConfig, NewPairs, Erased, Key, NewPair);
        {set_initial, NewPair} ->
            do_update(Fun, NewAcc, Keys, Rest, UUID,
                      NewConfig, NewPairs, Erased, Key, NewPair);
        {set_fresh, {NewKey, NewValue}} ->
            NewPair = {NewKey, attach_vclock(NewValue, UUID)},
            do_update(Fun, NewAcc, Keys, Rest, UUID,
                      NewConfig, NewPairs, Erased, Key, NewPair)
    end.

do_update(Fun, Acc, Keys, Rest, UUID, NewConfig, NewPairs, Erased, OldKey,
          {NewKey, NewValue}) ->
    {Rest1, Erased1} =
        case NewKey =:= OldKey of
            true ->
                {Rest, Erased};
            false ->
                %% key has changed, so drop the pair it displaces from the
                %% part of the config we have not processed yet, and erase the
                %% old key from ns_config_ets_dup
                {maps:remove(NewKey, Rest), [OldKey | Erased]}
        end,

    do_update_rec(Fun, Acc, Keys, Rest1, UUID, NewConfig#{NewKey => NewValue},
                  NewPairs#{NewKey => NewValue}, Erased1).

update(Fun) ->
    update_with_vclocks(
      fun (Key, Value, _VClock) ->
              Fun({Key, Value})
      end).

update_with_vclocks(Fun) ->
    {ok, _} =
        update_with_vclocks(
          fun (Key, Value, VClock, Acc) ->
                  {Fun(Key, Value, VClock), Acc}
          end, unused),

    ok.

update_with_vclocks(Fun, Acc) ->
    update_with_changes(
      fun (Config, UUID) ->
              do_update_rec(Fun, Acc, Config, UUID)
      end).

%% Applies given Fun to value of given Key. The Key must exist.
-spec update_key(term(), fun((term()) -> term())) ->
                        ok | {error | exit | throw, any(), any()}.
update_key(Key, Fun) ->
    update_with_changes(
      fun (Config, UUID) ->
              case update_key_inner(Config, UUID, Key, Fun) of
                  false ->
                      erlang:throw({config_key_not_found, Key});
                  V ->
                      V
              end
      end).

update_key(Key, Fun, Default) ->
    update_with_changes(
      fun (Config, UUID) ->
              case update_key_inner(Config, UUID, Key, Fun) of
                  false ->
                      case Default of
                          ?DELETED_MARKER ->
                              {#{}, Config};
                          _ ->
                              NewConfig =
                                  update_config_key(Key, Default,
                                                    Config,
                                                    UUID),
                              {#{Key => maps:get(Key, NewConfig)}, NewConfig}
                      end;
                  V ->
                      V
              end
      end).

update_key_inner(Config, UUID, Key, Fun) when is_map(Config) ->
    case maps:find(Key, Config) of
        error ->
            false;
        {ok, OldValue} ->
            case strip_metadata(OldValue) of
                ?DELETED_MARKER ->
                    false;
                StrippedValue ->
                    case Fun(StrippedValue) of
                        StrippedValue ->
                            {#{}, Config};
                        NewValue ->
                            NewConfig = update_config_key(Key, NewValue,
                                                          Config, UUID),
                            {#{Key => maps:get(Key, NewConfig)}, NewConfig}
                    end
            end
    end.


-spec update_sub_key(term(), term(), fun((term()) -> term())) ->
                            ok | {error | exit | throw, any(), any()}.
update_sub_key(Key, SubKey, Fun) ->
    update_key(Key, fun (PList) ->
                            RV = misc:key_update(SubKey, PList, Fun),
                            case RV of
                                false -> PList;
                                _ -> RV
                            end
                    end).

%% Set subkeys of certain key in config. If some of the subkeys do not exist
%% they are created.
set_sub(Key, SubKVList) ->
    ok = update_key(Key,
                    fun (PList) ->
                            set_sub_kvlist(PList, SubKVList)
                    end, SubKVList).

set_sub_kvlist(PList, []) ->
    PList;
set_sub_kvlist(PList, [ {SubKey, Value} | Rest ]) ->
    Replace = fun (_) -> Value end,
    NewPList =
        case misc:key_update(SubKey, PList, Replace) of
            false ->
                [ {SubKey, Value} | PList ];
            RV -> RV
        end,
    set_sub_kvlist(NewPList, Rest).

clear(Keep) -> gen_server:call(?MODULE, {clear, Keep}).

reload() ->
    gen_server:call(?MODULE, reload).

get_key_ids_in_use() ->
    gen_server:call(?MODULE, get_key_ids_in_use).

% ----------------------------------------

% Returns an opaque Config object that's a snapshot of the configuration.
% The Config object can be passed to the search*() related set
% of functions.

get() ->
    diag_handler:diagnosing_timeouts(
      fun () -> ns_config:get(?DEFAULT_TIMEOUT) end).

get(Timeout) ->
    gen_server:call(?MODULE, get, Timeout).

-spec get_kv_list() -> [{term(), term()}].
get_kv_list() -> get_kv_list(?DEFAULT_TIMEOUT).

-spec get_kv_list(timeout()) -> [{term(), term()}].
get_kv_list(Timeout) -> get_kv_list_with_config(ns_config:get(Timeout)).

get_kv_list_with_config(Config) ->
    dynamic_to_kvlist(config_dynamic(Config)).

-spec get_kv_map() -> map().
get_kv_map() -> get_kv_map(?DEFAULT_TIMEOUT).

-spec get_kv_map(timeout() | term()) -> map().
get_kv_map(Timeout) when is_integer(Timeout) orelse Timeout =:= infinity ->
    config_dynamic(ns_config:get(Timeout));
get_kv_map(Config) ->
    config_dynamic(Config).

% ----------------------------------------

search(Key) ->
    case search_ets(Key) of
        false ->
            case search_renamed_node(fun search_ets/1, Key) of
                retry ->
                    search_ets(Key);
                Res ->
                    Res
            end;
        Res ->
            Res
    end.

search_ets(Key) ->
    case ets:lookup(ns_config_ets_dup, Key) of
        [{_, ?DELETED_MARKER}] ->
            false;
        [{_, V}] ->
            {value, V};
        _ ->
            false
    end.

%% During node rename node() changes some time before the node keys are
%% renamed, so the keys might be stored under the other name
search_renamed_node(Search, {node, Node, SubKey}) ->
    case dist_manager:get_node_keys_rename() of
        {OldNode, NewNode} ->
            case lists:member(Node, [OldNode, NewNode]) of
                true ->
                    %% The keys can be renamed between the lookups, so the
                    %% old name is looked up first and the new name wins
                    OldRes = Search({node, OldNode, SubKey}),
                    NewRes = Search({node, NewNode, SubKey}),
                    case {NewRes, OldRes} of
                        {{value, V}, _} ->
                            {value, misc:rewrite_value(NewNode, Node, V)};
                        {false, {value, V}} ->
                            {value, misc:rewrite_value(OldNode, Node, V)};
                        {false, false} ->
                            false
                    end;
                false ->
                    false
            end;
        %% The rename might have finished after the lookup missed, which only
        %% matters if the lookup was in the current config
        undefined when Node =:= node() ->
            retry;
        undefined ->
            false
    end;
search_renamed_node(_Search, _Key) ->
    false.

read_key_fast(Key, Default) ->
    case search(Key) of
        {value, V} ->
            V;
        false ->
            Default
    end.

get_timeout(Operation, Default) ->
    search_node_with_default(?TIMEOUT_KEY(Operation), Default).

search_node(Key) -> search_node(latest(), Key).

search(?NS_CONFIG_LATEST_MARKER, Key) ->
    search(Key);
search(Config, Key) ->
    case search_config(Config, Key) of
        false ->
            case search_renamed_node(search_config(Config, _), Key) of
                retry ->
                    false;
                Res ->
                    Res
            end;
        Res ->
            Res
    end.

search_config(Config, Key) ->
    case search_raw(Config, Key) of
        {value, X} ->
            case strip_metadata(X) of
                ?DELETED_MARKER ->
                    false;
                V ->
                    {value, V}
            end;
        false -> false
    end.

search(Config, Key, Default) ->
    case search(Config, Key) of
        {value, V} ->
            V;
        false ->
            Default
    end.

search_with_vclock(Config, Key) ->
    case search_raw(Config, Key) of
        {value, RawValue} ->
            {value, strip_metadata(RawValue), extract_vclock(RawValue)};
        false ->
            false
    end.

search_node(Config, Key) ->
    search_node(node(), Config, Key).

search_node_with_default(Key, Default) ->
    search_node_with_default(latest(), Key, Default).

search_node_with_default(Config, Key, Default) ->
    search_node_with_default(node(), Config, Key, Default).

search_node_with_default(Node, Config, Key, Default) ->
    case search_node(Node, Config, Key) of
        {value, V} ->
            V;
        false ->
            Default
    end.

search_node(Node, Config, Key, Default) ->
    case search(Config, {node, Node, Key}) of
        {value, Value} -> Value;
        false          -> search(Config, Key, Default)
    end.

search_node(Node, Config, Key) ->
    case search(Config, {node, Node, Key}) of
        {value, _} = V -> V;
        false          -> search(Config, Key)
    end.

% Returns the Value or undefined.

search_prop(Config, Key, SubKey) ->
    search_prop(Config, Key, SubKey, undefined).

search_node_prop(Config, Key, SubKey) ->
    search_node_prop(node(), Config, Key, SubKey, undefined).

% Returns the Value or the DefaultSubVal.

search_prop(Config, Key, SubKey, DefaultSubVal) ->
    case search(Config, Key) of
        {value, PropList} ->
            proplists:get_value(SubKey, PropList, DefaultSubVal);
        false ->
            DefaultSubVal
    end.

search_node_prop(?NS_CONFIG_LATEST_MARKER, Key, SubKey, DefaultSubVal) ->
    search_node_prop(node(), ?NS_CONFIG_LATEST_MARKER, Key, SubKey, DefaultSubVal);
search_node_prop(Node, Config, Key, SubKey) when is_atom(Node) ->
    search_node_prop(Node, Config, Key, SubKey, undefined);
search_node_prop(Config, Key, SubKey, DefaultSubVal) ->
    search_node_prop(node(), Config, Key, SubKey, DefaultSubVal).

search_node_prop(Node, Config, Key, SubKey, DefaultSubVal) ->
    case search_node(Node, Config, Key) of
        {value, PropList} ->
            case proplists:lookup(SubKey, PropList) of
                none ->
                    search_prop(Config, Key, SubKey, DefaultSubVal);
                {SubKey, Val} ->
                    Val
            end;
        false ->
            DefaultSubVal
    end.

% The search_raw API does not strip out metadata from results.

search_raw(undefined, _Key) -> false;
search_raw([], _Key)        -> false;
search_raw([KVMap | Rest], Key) when is_map(KVMap) ->
    case search_map(KVMap, Key) of
        {value, _} = R -> R;
        false          -> search_raw(Rest, Key)
    end;
search_raw(KVMap, Key) when is_map(KVMap) ->
    search_map(KVMap, Key);
search_raw(#config{static = SL} = Config, Key) ->
    search_raw([config_dynamic(Config) | SL], Key).

upgrade_config_explicitly(Upgrader) ->
    gen_server:call(?MODULE, {upgrade_config_explicitly, Upgrader},
                    ?UPGRADE_TIMEOUT).

-spec config_version_token() -> config_version_token().
config_version_token() ->
    {ets:lookup(ns_config_announces_counter, changes_counter), erlang:whereis(?MODULE)}.

fold_kvpair(Fun, Key, Value, Acc) ->
    case strip_metadata(Value) of
        ?DELETED_MARKER ->
            Acc;
        V ->
            Fun(Key, V, Acc)
    end.

fold(_Fun, Acc, undefined) ->
    Acc;
fold(_Fun, Acc, []) ->
    Acc;
fold(Fun, Acc0, [KVMap | Rest]) ->
    fold(Fun, fold_dynamic(Fun, Acc0, KVMap), Rest);
fold(Fun, Acc, KVMap) when is_map(KVMap) ->
    fold_dynamic(Fun, Acc, KVMap);
fold(Fun, Acc, #config{static = SL} = Config) ->
    fold_dynamic(Fun, fold(Fun, Acc, SL), config_dynamic(Config));
fold(Fun, Acc, ?NS_CONFIG_LATEST_MARKER) ->
    fold(Fun, Acc, ns_config:get()).

%% Implementation

% Removes metadata like METADATA_VCLOCK from results.
strip_metadata([{?METADATA_VCLOCK, _} | Rest]) ->
    Rest;
strip_metadata([{?METADATA_VCLOCK, _, _} | Rest]) ->
    Rest;
strip_metadata(Value) ->
    Value.

extract_vclock([First | _]) ->
    case First of
        {?METADATA_VCLOCK, Clock} ->
            {0, Clock};
        {?METADATA_VCLOCK, PurgeTS, Clock} ->
            {PurgeTS, Clock};
        _ ->
            {0, []}
    end;
extract_vclock(_) ->
    {0, []}.

build_vclock(0, Clock) ->
    {?METADATA_VCLOCK, Clock};
build_vclock(PurgeTS, Clock) ->
    {?METADATA_VCLOCK, PurgeTS, Clock}.

%% Increment the vclock in V2 and replace the one in V1
increment_vclock(NewValue, OldValue, Node) ->
    TS = tombstone_agent:vclock_ts(),
    {PurgeTS, OldVClock} = extract_vclock(OldValue),
    NewVClock = lists:sort(vclock:increment(Node, TS, OldVClock)),
    [build_vclock(PurgeTS, NewVClock) | strip_metadata(NewValue)].

%% Set the vclock in NewValue to one that descends from both
merge_vclocks(NewValue, OldValue) ->
    {PurgeTS, NewValueVClock} = extract_vclock(NewValue),
    {_, OldValueVClock} = extract_vclock(OldValue),
    case NewValueVClock =:= [] andalso
        OldValueVClock =:= [] andalso PurgeTS =:= 0 of
        true ->
            NewValue;
        _ ->
            NewVClock = lists:sort(vclock:merge([OldValueVClock, NewValueVClock])),
            [build_vclock(PurgeTS, NewVClock) | strip_metadata(NewValue)]
    end.

attach_vclock(Value, Node) ->
    TS = tombstone_agent:vclock_ts(),
    VClock = lists:sort(vclock:increment(Node, TS, vclock:fresh())),
    PurgeTS = tombstone_agent:purge_ts(),
    [build_vclock(PurgeTS, VClock) | strip_metadata(Value)].

%% NOTE: this function is not supposed to be used widely. It won't
%% "scale" with size of config. It is ok with existing limits of
%% config, but before we're able to switch to newer config we might
%% have to adapt users of this function to use some other way to track
%% "revision" of config they see. (Or not, if other config has some
%% "natural" way to track revision of data, e.g. ZAB's/RAFT's txn ids
%% or equivalent multi-paxos thing).
%%
%% Pre-8.5 version considers the deleted keys when calculating the rev.
compute_global_rev_pre_85(?NS_CONFIG_LATEST_MARKER) ->
    compute_global_rev_pre_85(ns_config:get());
compute_global_rev_pre_85(Config) ->
    KVList = get_kv_map(Config),
    maps:fold(
      fun ({local_changes_count, _}, Value, Acc) ->
              %% local_changes_count never gets deleted, so it should be safe
              %% to ignore the purge timestamp
              %%
              %% N.B. this is no longer correct - we delete the keys on node
              %% ejection/compat upgrade to 8.5. See also
              %% `compute_global_rev/1` below.
              {_, VC} = extract_vclock(Value),
              Acc + vclock:count_changes(VC);
          (_, _, Acc) ->
              Acc
      end, 0, KVList).

%% Post-8.5 version of this function skips deleted keys when calculating the
%% rev. This lets us delete them when we eject a node from a cluster without
%% the rev going backwards (as we can roll up the ejected node's vclock counters
%% into the orchestrators to prevent the rev from going backwards). This stops
%% us from growing the config for every node that has ever been in the cluster.
compute_global_rev(?NS_CONFIG_LATEST_MARKER) ->
    compute_global_rev(ns_config:get());
compute_global_rev(Config) ->
    KVList = get_kv_map(Config),
    maps:fold(
      fun ({local_changes_count, _}, Value, Acc) ->
              case strip_metadata(Value) of
                  ?DELETED_MARKER ->
                      Acc;
                  _ ->
                      {_, VC} = extract_vclock(Value),
                      Acc + vclock:count_changes(VC)
              end;
          (_, _, Acc) ->
              Acc
      end, 0, KVList).

%% gen_server callbacks

upgrade_config(Config) ->
    Upgrader = fun (Cfg) ->
                       (Cfg#config.policy_mod):upgrade_config(Cfg)
               end,
    upgrade_config(Config, Upgrader).

upgrade_config(Config, Upgrader) ->
    do_upgrade_config(Config, Upgrader(Config), Upgrader).

upgrade_vclock(V, OldV, UUID) when is_list(OldV) ->
    case lists:keyfind(?METADATA_VCLOCK, 1, OldV) of
        false ->
            %% we encountered plenty of upgrade problems coming from the fact
            %% that both old and new values miss vclock;
            %% in this case the new value can be reverted by the old value
            %% replicated from not yet updated node;
            %% we solve this by attaching vclock to new value;
            attach_vclock(V, UUID);
        _ ->
            %% Base the clock and purge timestamp on the value being replaced,
            %% so the upgraded value descends from it however the upgrader
            %% stamped it and is not reverted by a node that still holds the old
            %% value
            increment_vclock(V, merge_vclocks(OldV, V), UUID)
    end;
upgrade_vclock(V, _, UUID) ->
    attach_vclock(V, UUID).

do_upgrade_config(Config, [], _Upgrader) -> Config;
do_upgrade_config(#config{uuid = UUID} = Config, Changes, Upgrader) ->
    ?log_info("Upgrading config by changes:~n~p~n",
              [ns_config_log:sanitize(Changes)]),
    NewDynamic =
        lists:foldl(
          fun (Change, Acc) ->
                  {K, V} = case Change of
                               {set, K0, V0} ->
                                   {K0, V0};
                               {delete, K0} ->
                                   {K0, ?DELETED_MARKER}
                           end,

                  case maps:find(K, Acc) of
                      error ->
                          case V of
                              ?DELETED_MARKER ->
                                  Acc;
                              _ ->
                                  Acc#{K => attach_vclock(V, UUID)}
                          end;
                      {ok, OldV} ->
                          NewV = upgrade_vclock(V, OldV, UUID),
                          Acc#{K => NewV}
                  end
          end,
          config_dynamic(Config),
          Changes),
    NewConfig = set_config_dynamic(Config, NewDynamic),
    do_upgrade_config(NewConfig, Upgrader(NewConfig), Upgrader).

bump_local_changes_counter_full(#config{uuid = UUID} = Config) ->
    DynamicCfg = config_dynamic(Config),
    Key = {local_changes_count, UUID},
    OldValue =
        case maps:find(Key, DynamicCfg) of
            {ok, V} -> V;
            _ -> []
        end,
    NewValue = increment_vclock([], OldValue, UUID),
    NewDynamic = DynamicCfg#{Key => NewValue},
    NewCounterPair = {Key, NewValue},
    {set_config_dynamic(Config, NewDynamic), NewCounterPair}.

bump_local_changes_counter(Config) ->
    {NewCfg, _} = bump_local_changes_counter_full(Config),
    NewCfg.

do_init(Config) ->
    erlang:process_flag(trap_exit, true),

    %% NOTE: catch is needed because init may be called more than once via
    %% handle_call(reload,...) path
    (catch ets:new(ns_config_ets_dup, [public, set, named_table])),
    ets:delete_all_objects(ns_config_ets_dup),
    (catch ets:new(ns_config_announces_counter, [set, named_table])),
    ets:insert_new(ns_config_announces_counter, {changes_counter, 0}),
    UpgradedConfig = (Config#config.upgrade_config_fun)(Config),
    InitialState =
        if
            UpgradedConfig =/= Config ->
                ?log_debug("Upgraded initial config:~n~p~n", [ns_config_log:sanitize(UpgradedConfig)]),
                initiate_save_config(bump_local_changes_counter(UpgradedConfig));
            true ->
                UpgradedConfig
        end,
    update_ets_dup(get_kv_map(InitialState)),
    {ok, update_keys_in_use(InitialState)}.

init({with_state, LoadedConfig} = Init) ->
    do_init(LoadedConfig#config{init = Init});
init({full, ConfigPath, DirPath, PolicyMod} = Init) ->
    erlang:process_flag(priority, high),
    {ok, DekSnapshot} = cb_crypto:fetch_deks_snapshot(configDek),
    case load_config(ConfigPath, DirPath, PolicyMod, DekSnapshot) of
        {ok, Config} ->
            tombstone_agent:refresh(),
            IsEnterprise = cluster_compat_mode:is_enterprise(Config),
            do_init(Config#config{init = Init,
                                  saver_mfa = {PolicyMod, encrypt_and_save, []},
                                  supports_encryption = IsEnterprise,
                                  upgrade_config_fun = fun upgrade_config/1});
        Error ->
            {stop, Error}
    end;
init({pull_from_node, Node} = Init) ->
    RemoteCfg = ns_config_rep:get_remote(Node, infinity),
    MapCfg = ensure_config_is_map(RemoteCfg),
    {_, KVMap} = drop_deletes(duplicate_node_keys(MapCfg, Node, node())),
    Cfg = set_config_dynamic(
            #config{policy_mod = ns_config_default,
                    saver_mfa = {?MODULE, do_not_save_config, []},
                    upgrade_config_fun = fun (C) -> C end,
                    init = Init},
            KVMap),
    do_init(Cfg);
init([ConfigPath, PolicyMod]) ->
    init({full, ConfigPath, undefined, PolicyMod}).

%% The couchdb node runs under its own name, so it can only resolve node
%% scoped keys if it holds a copy of them under that name
duplicate_node_keys(KVMap, FromNode, ToNode) ->
    maps:fold(fun ({node, Node, Key}, Value, Acc) when Node =:= FromNode ->
                      Acc#{{node, ToNode, Key} => Value};
                  (_, _, Acc) ->
                      Acc
              end, KVMap, KVMap).

-spec wait_saver(#config{}, infinity | non_neg_integer()) -> {ok, #config{}} | timeout.
wait_saver(State, Timeout) ->
    case State#config.saver_pid of
        undefined ->
            ?log_debug("Done waiting for saver."),
            {ok, State};
        {Pid, _Continuation} ->
            ?log_debug("Waiting for running saver"),
            receive
                {'EXIT', Pid, _Reason} = X ->
                    ?log_debug("Got exit from saver: ~p", [X]),
                    {noreply, NewState} = handle_info(X, State),
                    wait_saver(NewState, Timeout)
            after Timeout ->
                    timeout
            end
    end.

terminate(Reason, State) ->
    ?log_debug("Config is terminating with reason ~p", [Reason]),
    case wait_saver(State, ?TERMINATE_SAVE_TIMEOUT) of
        timeout ->
            ale:warn(?USER_LOGGER,
                     "Termination wait for ns_config saver process timed out.");
        _ -> ok
    end.

code_change(_OldVsn, State, _Extra) -> {ok, State}.
handle_cast(stop, State) ->
    {stop, shutdown, State}.

handle_info({'EXIT', Pid, Reason},
            #config{saver_pid = {MyPid, Continuation},
                    pending_more_save = NeedMore} = State) when MyPid =:= Pid ->
    NewState = State#config{saver_pid = undefined, pending_dek_ids = []},
    case Reason of
        normal ->
            Continuation(ok),
            ok;
        _ ->
            Continuation(Reason),
            ?log_error("Saving ns_config failed. Trying to ignore: ~p", [Reason])
    end,
    S = case NeedMore of
            {true, AnotherContinuation} ->
                initiate_save_config(NewState, AnotherContinuation);
            false ->
                NewState
        end,
    {noreply, update_keys_in_use(S)};
handle_info(Info, State) ->
    ?log_warning("Unhandled message: ~p", [Info]),
    {noreply, State}.

handle_call(sync, _From, State) ->
    {reply, ok, State};
handle_call(reload, _From, State) ->
    ?log_debug("Reload config"),
    wait_saver(State, infinity),
    case init(State#config.init) of
        {ok, State2} ->
            {reply, ok, State2};
        {stop, Error} ->
            ale:warn(?USER_LOGGER, "reload failed: ~p", [Error]),
            {reply, {error, Error}, State}
    end;

handle_call(resave, From, State) ->
    {noreply, initiate_save_config(State, gen_server:reply(From, _))};

handle_call(reannounce, _From, State) ->
    %% we have to assume those are all genuine just made local changes
    announce_locally_made_changes(get_kv_map(State)),
    {reply, ok, State};

handle_call(get, _From, State) ->
    {reply, State, State};

handle_call(regenerate_node_uuid, From, State) ->
    NewUUID = couch_uuids:random(),
    Key = {node, node(), uuid},
    Value = attach_vclock(NewUUID, NewUUID),
    ?log_debug("Regenerated node UUID: ~p ~n", [NewUUID]),
    Fun =
        fun (Config, _) ->
                {#{Key => Value}, Config#{Key => Value}}
        end,
    {reply, ok, NewState} = handle_call({update_with_changes, Fun}, From,
                                        State),
    {reply, ok, NewState#config{uuid=NewUUID}};

handle_call({update_with_changes, Fun}, _From, #config{uuid = UUID} = State) ->
    OldKVMap = config_dynamic(State),
    case do_update_with_changes(Fun, OldKVMap, UUID) of
        {ok, NewPairs, Erased, NewConfig, Reply} ->
            case {maps:size(NewPairs), Erased} of
                {0, []} ->
                    {reply, Reply, State};
                {_, _} ->
                    NewState = set_config_dynamic(State, NewConfig),

                    {FinalState, FinalPairs} =
                        case maps:size(NewPairs) =/= 0 of
                            true ->
                                %% Bump the counter only if there are real
                                %% (non-erase changes).
                                {NewState1, {CounterK, CounterV}} =
                                    bump_local_changes_counter_full(NewState),
                                {NewState1, NewPairs#{CounterK => CounterV}};
                            false ->
                                {NewState, NewPairs}
                        end,

                    apply_changes_to_ets_dup(FinalPairs, Erased, NewConfig),
                    announce_locally_made_changes(FinalPairs),
                    {reply, Reply, initiate_save_config(FinalState)}
            end;
        {error, Error} ->
            {reply, Error, State}
    end;

handle_call({clear, Keep}, From, State) ->
    false = lists:member({node, node(), uuid}, Keep),

    NewUUID = couch_uuids:random(),
    NewDynamic0 =
        maps:filtermap(
          fun(K, V) ->
                  case lists:member(K, Keep) of
                      true ->
                          {true, attach_vclock(V, NewUUID)};
                      false ->
                          false
                  end
          end,
          config_dynamic(State)),
    NewDynamic =
        NewDynamic0#{{node, node(), uuid} => attach_vclock(NewUUID, NewUUID)},
    NewState = initiate_save_config(
                 set_config_dynamic(State#config{uuid = NewUUID},
                                    NewDynamic)),
    RV = handle_call(reload, From, NewState),
    ?log_debug("Full result of clear:~n~p", [ns_config_log:sanitize(RV)]),
    RV;

%% Can be removed once min-compat is Totoro
handle_call({merge_ns_couchdb_config, NewKVList0, FromNode}, From, State)
  when is_list(NewKVList0) ->
    handle_call({merge_ns_couchdb_config, maps:from_list(NewKVList0), FromNode},
                From, State);
handle_call({merge_ns_couchdb_config, NewKVMap0, FromNode}, _From, State)
  when is_map(NewKVMap0) ->
    OldCfg = config_dynamic(State),
    NewCfg = maps:merge(OldCfg,
                        duplicate_node_keys(NewKVMap0, FromNode, node())),
    C = {cas_config, NewCfg, [], OldCfg, remote},
    {reply, true, NewState0} = handle_call(C, [], State),

    %% {cas_config, ..} above would have announced any deletions if anybody
    %% cares about them. Now we can drop them.
    {Deletes, FinalDynamic} = drop_deletes(config_dynamic(NewState0)),
    erase_ets_dup(Deletes),
    NewState = set_config_dynamic(NewState0, FinalDynamic),

    {reply, ok, NewState};
handle_call(merge_dynamic_and_static, _From, State) ->
    OldDynamic = config_dynamic(State),
    NewKVMap = do_merge_dynamic_and_static([OldDynamic], State),
    C = {cas_config, NewKVMap, [], OldDynamic, remote},
    {reply, true, NewState} = handle_call(C, [], State),
    {reply, ok, NewState};
handle_call({cas_config, NewKV, ExtraLocalChanges, OldKV, Type},
            _From, State) when is_map(NewKV) andalso is_map(OldKV) ->
    case OldKV =:= config_dynamic(State) of
        true ->
            NewState = set_config_dynamic(State, NewKV),
            cas_config_inner(Type, ExtraLocalChanges, State, NewState);
        _ ->
            {reply, false, State}
    end;
handle_call({upgrade_config_explicitly, Upgrader}, _From, State) ->
    OldKVMap = get_kv_map(State),
    NewConfig0 = upgrade_config(State, Upgrader),

    case OldKVMap =:= get_kv_map(NewConfig0) of
        true ->
            {reply, ok, State};
        false ->
            NewConfig = bump_local_changes_counter(NewConfig0),
            Diff = diff_config(NewConfig, State),

            update_ets_dup(Diff),
            announce_locally_made_changes(Diff),
            {reply, ok, initiate_save_config(NewConfig)}
    end;

handle_call(get_key_ids_in_use, _From,
            #config{key_ids_in_use = CurKeyIds,
                    pending_dek_ids = Pending} = State) ->
    Res = case CurKeyIds of
              {ok, Ids} -> {ok, Ids ++ Pending};
              {error, E} -> {error, E}
          end,
    {reply, Res, State}.

%%--------------------------------------------------------------------

%% Accessors for the dynamic part of the config. Nothing outside this block
%% should touch #config.dynamic directly.
%%
%% dynamic config is historically a list which is inefficient when we have
%% a lot of keys (scales with cluster size). To allow us to modify the backing
%% storage in the future, we consolidated all accessors here.

%% TODO: We're currently just taking the first dynamic KVList,
%%       and should instead be smushing all the dynamic KVLists together?
config_dynamic(#config{dynamic = [X | _]}) -> X;
config_dynamic(#config{dynamic = []})      -> empty_dynamic().

set_config_dynamic(#config{} = Config, Dynamic) when is_map(Dynamic) ->
    Config#config{dynamic = [Dynamic]}.

empty_dynamic() -> #{}.

%% Conversions for the boundaries that must stay list shaped: the replication
%% wire format, config.dat, and the get_kv_list APIs.
%% Uses an ordered iterator to ensure that the resulting list order is well
%% defined.
dynamic_to_kvlist(Dynamic) -> maps:to_list(maps:iterator(Dynamic, ordered)).

search_map(Dynamic, Key) ->
    case maps:find(Key, Dynamic) of
        {ok, V} -> {value, V};
        error   -> false
    end.

fold_dynamic(Fun, Acc, Dynamic) ->
    maps:fold(fun (K, V, A) -> fold_kvpair(Fun, K, V, A) end, Acc, Dynamic).

-spec diff_dynamic_config(map(), map()) -> map().
diff_dynamic_config(New, Old) ->
    maps:fold(
      fun(Key, Value, Acc) ->
              case maps:find(Key, Old) of
                  %% Note the match against "Value" which is the new value
                  {ok, Value} -> Acc;
                  _ -> Acc#{Key => Value}
              end
      end, #{}, New).

diff_config(NewConfig, OldConfig) ->
    diff_dynamic_config(config_dynamic(NewConfig),
                        config_dynamic(OldConfig)).

%%--------------------------------------------------------------------

-spec ensure_config_is_map(map() | list()) -> map().
ensure_config_is_map(Config) when is_map(Config) ->
    Config;
ensure_config_is_map(Config) when is_list(Config) ->
    maps:from_list(Config).

-spec ensure_config_is_list(map() | list()) -> list().
ensure_config_is_list(Config) when is_map(Config) ->
    maps:to_list(Config);
ensure_config_is_list(Config) when is_list(Config) ->
    Config.

cas_config_inner(Type, ExtraLocalChanges, State, NewState0) ->
    HaveExtraLocalChanges = (ExtraLocalChanges =/= []),

    NewState =
        case {Type, HaveExtraLocalChanges} of
            {local, _} ->
                bump_local_changes_counter(NewState0);
            {remote, true} ->
                bump_local_changes_counter(NewState0);
            {remote, false} ->
                NewState0
        end,

    Diff = diff_config(NewState, State),
    update_ets_dup(Diff),

    {LocalDiff, RemoteDiff} =
        case {Type, HaveExtraLocalChanges} of
            {local, _} ->
                {Diff, #{}};
            {remote, false} ->
                {#{}, Diff};
            {remote, true} ->
                %% if we reach here, we definitely bumped local change
                %% counter, so we need to make sure it's replicated
                %% immediately too
                ToReplicate =
                    [{local_changes_count, uuid(State)} |
                     ExtraLocalChanges],

                maps:fold(
                    fun(Key, Value, {Local, Remote}) ->
                            case lists:member(Key, ToReplicate) of
                                true ->
                                    {Local#{Key => Value}, Remote};
                                false ->
                                    {Local, Remote#{Key => Value}}
                            end
                    end, {#{}, #{}}, Diff)
        end,

    announce_locally_made_changes(LocalDiff),
    announce_changes(RemoteDiff),

    {reply, true, initiate_save_config(NewState)}.

dynamic_config_path(DirPath) ->
    C = filename:join(DirPath, "config.dat"),
    ok = filelib:ensure_dir(C),
    C.

merge_dynamic_and_static() ->
    gen_server:call(?MODULE, merge_dynamic_and_static, infinity).

do_merge_dynamic_and_static(DynamicList,
                            #config{static = [S, DefaultConfig],
                                    uuid = UUID}) ->
    DefaultConfigWithVClocks =
        maps:fold(
          fun ({node, Node, _} = K, V, Acc) when Node =:= node() ->
                  Acc#{K => attach_vclock(V, UUID)};
              (K, V, Acc) ->
                  Acc#{K => V}
          end, #{}, DefaultConfig),

    %% Foremost list takes precedence, so we foldr
    MergedDynamic =
        lists:foldr(fun(Dynamic, Acc) ->
                            maps:merge(Acc, Dynamic)
                    end, #{}, DynamicList),

    %% Order of precedence:
    %% Dynamic > Static > Default
    MergedAll =
        maps:merge(maps:merge(DefaultConfigWithVClocks, S), MergedDynamic),

    maps:remove(directory, MergedAll).

load_config(ConfigPath, DirPath, PolicyMod, DekSnapshot) ->
    DefaultConfig = PolicyMod:default(?LATEST_VERSION_NUM),
    % Static config file.
    ?log_info("Loading static config from ~p", [ConfigPath]),
    case load_file(txt, ConfigPath, DekSnapshot) of
        {ok, S} ->
            StaticMap = maps:from_list(S),
            DefaultMap = maps:from_list(DefaultConfig),
            %% Dynamic data directory.
            DirPath2 =
                case DirPath of
                    undefined ->
                        {value, DP} = search([StaticMap, DefaultMap],
                                             directory),
                        DP;
                    _ -> DirPath
                end,
            % Dynamic config file.
            C = dynamic_config_path(DirPath2),
            ok = filelib:ensure_dir(C),
            ?log_info("Loading dynamic config from ~p", [C]),
            Dynamic0 = case load_file(bin, C, DekSnapshot) of
                           {ok, DRead} ->
                               %% This is needed for backward compatibility
                               %% (to read config.dat created by pre-7.9)
                               PolicyMod:decrypt(DRead);
                           not_found ->
                               ?log_info("No dynamic config file found. Assuming we're brand new node"),
                               #{}
                       end,
            ?log_debug("Here's full dynamic config we loaded:~n~p", [ns_config_log:sanitize(Dynamic0)]),

            Dynamic1 =
                case Dynamic0 of
                    KVMap when is_map(KVMap) ->
                        [KVMap];
                    %% config.dat written before the dynamic config became
                    %% a map
                    KVLists when is_list(KVLists) ->
                        lists:map(fun maps:from_list/1, KVLists)
                end,

            {UUID, Dynamic2} =
                case search(Dynamic1, {node, node(), uuid}) of
                    false ->
                        UUID0 = couch_uuids:random(),
                        Key = {node, node(), uuid},
                        Value = attach_vclock(UUID0, UUID0),

                        [KVs | RestKVs] = Dynamic1,
                        KVs1 = KVs#{Key => Value},

                        {UUID0, [KVs1 | RestKVs]};
                    {value, UUID0} ->
                        {UUID0, Dynamic1}
                end,

            Config1 = #config{static = [StaticMap, DefaultMap],
                              policy_mod = PolicyMod,
                              uuid = UUID},
            DynamicMap = PolicyMod:fixup(
                           do_merge_dynamic_and_static(Dynamic2, Config1)),

            ?log_info("Here's full dynamic config we loaded + static & default "
                      "config:~n~p",
                      [ns_config_log:sanitize(DynamicMap)]),
            {ok, set_config_dynamic(Config1, DynamicMap)};
        E ->
            ?log_error("Failed loading static config: ~p", [E]),
            E
    end.

save_config_sync(#config{} = Config, DirPath, DS) ->
    save_config_sync(get_kv_map(Config), DirPath, DS);

save_config_sync(KVMap, DirPath, DS) when is_map(KVMap) ->
    C = dynamic_config_path(DirPath),
    ok = save_file(C, KVMap, DS).

do_not_save_config(_Config, _DekSnapshot) ->
    ok.

initiate_save_config(Config) ->
    initiate_save_config(Config, fun(_Res) -> ok end).
initiate_save_config(Config, NewContinuation) ->
    case Config#config.saver_pid of
        undefined ->
            {DekSnapshot, PendingDekId} =
                case Config#config.supports_encryption of
                    true ->
                        {ok, DS} = cb_crypto:fetch_deks_snapshot(configDek),
                        DekId = cb_crypto:get_dek_id(DS),
                        {DS, DekId};
                    false ->
                        {undefined, undefined}
                end,
            {M, F, ASuffix} = Config#config.saver_mfa,
            A = [Config, DekSnapshot | ASuffix],
            Pid = proc_lib:spawn_link(M, F, A),
            Config#config{saver_pid = {Pid, NewContinuation},
                          pending_more_save = false,
                          pending_dek_ids = [PendingDekId]};
        _ ->
            case Config of
                #config{pending_more_save = false} ->
                    Config#config{pending_more_save = {true, NewContinuation}};
                #config{pending_more_save = {true, PrevContinuation}} ->
                    Continuation = fun (Res) ->
                                       PrevContinuation(Res),
                                       NewContinuation(Res)
                                   end,
                    Config#config{pending_more_save = {true, Continuation}}
            end
    end.

announce_locally_made_changes(KVMap) when is_map(KVMap) andalso
                                          map_size(KVMap) =:= 0 ->
    ok;
announce_locally_made_changes(KVMap) when is_map(KVMap) ->
    announce_changes(KVMap),
    gen_event:notify(ns_config_events_local, maps:keys(KVMap)).

announce_changes(KVMap) when is_map(KVMap) andalso map_size(KVMap) =:= 0 ->
    ok;
announce_changes(KVMap) when is_map(KVMap) ->
    ets:update_counter(ns_config_announces_counter, changes_counter, 1),
    do_announce_changes(KVMap).

do_announce_changes(KVMap) when is_map(KVMap) ->
    %% Fire an event per changed key.
    maps:foreach(fun (Key, Value) ->
                         gen_event:notify(ns_config_events,
                                          {Key, strip_metadata(Value)})
                 end,
                 KVMap),
    %% Fire a generic event that 'something changed'.
    gen_event:notify(ns_config_events, KVMap).

update_ets_dup(KVMap) when is_map(KVMap) ->
    KVs = maps:fold(fun(K, V, Acc) ->
                            [{K, strip_metadata(V)} | Acc]
                    end, [], KVMap),
    ets:insert(ns_config_ets_dup, KVs).

%% New keys go in first, so that a renamed key is always found under at least
%% one of its names
apply_changes_to_ets_dup(Pairs, Erased, NewConfig) ->
    update_ets_dup(Pairs),
    erase_ets_dup([K || K <- Erased, not is_map_key(K, NewConfig)]).

erase_ets_dup(Keys) ->
    lists:foreach(
      fun (Key) ->
              ets:delete(ns_config_ets_dup, Key)
      end, Keys).

load_file(txt, ConfigPath, _) -> read_includes(ConfigPath);

load_file(bin, ConfigPath, DekSnapshot) ->
    case cb_crypto:read_file(ConfigPath, DekSnapshot) of
        {decrypted, B} -> {ok, binary_to_term(B)};
        {raw, <<>>} -> not_found;
        {raw, B} -> {ok, binary_to_term(B)};
        Error ->
            ?log_error("ns_config load_file(~s) returned error: ~p",
                       [ConfigPath, Error]),
            not_found
    end.

save_file(ConfigPath, Config, undefined) ->
    misc:atomic_write_file(ConfigPath, term_to_binary(Config));
save_file(ConfigPath, Config, DekSnapshot) ->
    cb_crypto:atomic_write_file(ConfigPath, term_to_binary(Config),
                                DekSnapshot).

-define(TOUCHED_KEYS, touched_keys).
touch_key(Key) ->
    Current = erlang:get(?TOUCHED_KEYS),
    true = (Current =/= undefined),
    New = ordsets:add_element(Key, Current),
    erlang:put(?TOUCHED_KEYS, New),
    ok.

with_touched_keys(Body) ->
    try
        undefined = erlang:put(?TOUCHED_KEYS, ordsets:new()),
        RV = Body(),
        TouchedKeys = ordsets:to_list(erlang:get(?TOUCHED_KEYS)),
        {RV, TouchedKeys}
    after
        erlang:erase(?TOUCHED_KEYS)
    end.

-spec merge_kv_pairs(map(), map(), uuid()) -> {map(), [key()]}.
merge_kv_pairs(RemoteKVMap, LocalKVMap, UUID)
  when is_map(RemoteKVMap) andalso is_map(LocalKVMap) ->
    with_touched_keys(
      fun() ->
              do_merge_kv_pairs(RemoteKVMap, LocalKVMap, UUID)
      end).

-spec do_merge_kv_pairs(map(), map(), uuid()) -> map().
do_merge_kv_pairs(RemoteKVMap, LocalKVMap, _UUID)
  when RemoteKVMap =:= LocalKVMap ->
    LocalKVMap;
do_merge_kv_pairs(RemoteKVMap, LocalKVMap, UUID)
  when is_map(RemoteKVMap) andalso is_map(LocalKVMap) ->
    Merger =
        fun (directory, _, LV) ->
                LV;
            ({node, Node, _}, [VClock | ?DELETED_MARKER], LV)
              when Node =:= node(), is_tuple(VClock),
                   element(1, VClock) =:= ?METADATA_VCLOCK ->
                %% we don't allow incoming replications of
                %% deletions of our per-node keys. This is
                %% because they (deletions) are done as part of
                %% ejecting us from cluster in which case we'll
                %% detect that (via nodes_wanted) and leave
                %% (resetting config).
                %%
                %% Allowing deletions in this case might break
                %% things in this node preventing it from leaving
                %% cluster.
                LV;
            ({node, Node, Key} = K, RV, LV)
              when Node =:= node() ->
                %% we want to make sure that that no one is able to
                %% modify our own UUID, database_dir or index_dir
                Bounce = (Key =:= uuid) orelse (Key =:= database_dir)
                    orelse (Key =:= index_dir),

                case Bounce of
                    true ->
                        case RV =:= LV of
                            true ->
                                %% same values imply same vclocks
                                %% so no real merge is needed
                                LV = merge_vclocks(LV, RV),
                                LV;
                            false ->
                                ?log_debug("Special-casing incoming "
                                           "replication of my node key ~p and "
                                           "different value. Overriding remote "
                                           "with local:~n local = ~p~n"
                                           "remote = ~p", [K, LV, RV]),
                                touch_key(K),
                                increment_vclock(LV,
                                                 merge_vclocks(LV, RV),
                                                 UUID)
                        end;
                    false ->
                        merge_values(K, RV, LV)
                end;
            (K, RV, LV) ->
                merge_values(K, RV, LV)
        end,
    maps:merge_with(Merger, RemoteKVMap, LocalKVMap).

-spec merge_values(key(), value(), value()) -> value().
merge_values(_K, RV, LV) when RV =:= LV ->
    RV;
merge_values(K, RV, LV) ->
    {RPurgeTS, RClock} = extract_vclock(RV),
    {LPurgeTS, LClock} = extract_vclock(LV),

    case RPurgeTS =:= LPurgeTS of
        true ->
            case {vclock:descends(RClock, LClock),
                  vclock:descends(LClock, RClock)} of
                {X, X} ->
                    Merged =
                        case {strip_metadata(LV), strip_metadata(RV)} of
                            {X1, X1} ->
                                touch_key(K),
                                [Loser, Winner] = lists:sort([LV, RV]),
                                merge_vclocks(Winner, Loser);
                            {?DELETED_MARKER, _} ->
                                RV;
                            {_, ?DELETED_MARKER} ->
                                LV;
                            {_, _} ->
                                touch_key(K),
                                merge_values_using_timestamps(K,
                                                              LV, LClock,
                                                              RV, RClock)
                        end,
                    Merged;
                {true, false} ->
                    RV;
                {false, true} ->
                    LV
            end;
        false ->
            %% Pick the value with the later timestamp, break ties using purge
            %% timestamps.
            RLatestTS = vclock:get_latest_timestamp(RClock),
            LLatestTS = vclock:get_latest_timestamp(LClock),

            [{_, Loser}, {_, Winner}] =
                lists:keysort(1,
                              [{{LLatestTS, LPurgeTS}, LV},
                               {{RLatestTS, RPurgeTS}, RV}]),

            ?log_debug("Purge timestamp conflict on field "
                       "~p:~n~p and~n~p, choosing the former.",
                       [K,
                        sanitize_just_value(K, Winner),
                        sanitize_just_value(K, Loser)]),

            Winner
    end.

sanitize_just_value(K, V) ->
    {_, Sanitized} = ns_config_log:sanitize({K, V}),
    Sanitized.

-spec merge_values_using_timestamps(key(),
                                    value(), vclock(),
                                    value(), vclock()) -> value().
merge_values_using_timestamps(K, LV, LClock, RV, RClock) ->
    LocalTS = vclock:get_latest_timestamp(LClock),
    RemoteTS = vclock:get_latest_timestamp(RClock),

    case {LocalTS >= RemoteTS, RemoteTS >= LocalTS} of
        {X1, X1} ->
            [Winner, Loser] = lists:sort([LV, RV]),

            log_conflict(LV,
                         "Conflicting configuration changes to field "
                         "~p:~n~p and~n~p, choosing the former.",
                         [K,
                          sanitize_just_value(K, Winner),
                          sanitize_just_value(K, Loser)]),

            merge_vclocks(Winner, Loser);
        {LocalNewer, RemoteNewer} ->
            true = LocalNewer xor RemoteNewer,

            [Winner, Loser] =
                case LocalNewer of
                    true ->
                        [LV, RV];
                    false ->
                        [RV, LV]
                end,

            log_conflict(LV,
                         "Conflicting configuration changes to field "
                         "~p:~n~p and~n~p, choosing the former, "
                         "which looks newer.",
                         [K,
                          sanitize_just_value(K, Winner),
                          sanitize_just_value(K, Loser)]),

            merge_vclocks(Winner, Loser)
    end.

log_conflict(LocalValue, Fmt, Args) ->
    case strip_metadata(LocalValue) of
        ?DELETED_MARKER ->
            %% Historically we've been treating delete conflicts specially and
            %% didn't log anything. Since these sort of conflicts are very
            %% common when nodes are removed/readded, continue to treat
            %% this specially.
            ok;
        _ ->
            ?log_debug(Fmt, Args)
    end.

read_includes(Path) -> read_includes([{include, Path}], []).

read_includes([{include, Path} | Terms], Acc) ->
    case file:consult(Path) of
        {ok, IncTerms}  -> read_includes(IncTerms ++ Terms, Acc);
        {error, enoent} -> {error, {bad_config_path, Path}};
        Error           -> Error
    end;
read_includes([X | Rest], Acc) -> read_includes(Rest, [X | Acc]);
read_includes([], Result)      -> {ok, lists:reverse(Result)}.

%% waits till all config change notifications are processed by
%% ns_config_events
sync_announcements() ->
    Pid = spawn(
            fun () ->
                    gen_event:sync_notify(ns_config_events,
                                          barrier)
            end),
    %% we don't need return value, but because this request will be
    %% queued we'll receive reply only after all currently queued
    %% messages to ns_config_events_local are consumed
    gen_event:which_handlers(ns_config_events_local),
    misc:wait_for_process(Pid, infinity).

latest() ->
    ?NS_CONFIG_LATEST_MARKER.

config_upgrade_to_85(Config) ->
    %% We need to roll up all of the vclocks of
    %% `{local_changes_count, <node uuid>}` keys from nodes that are no longer
    %% in the cluster into the vclock of the orchestrator (this node) and delete
    %% them. Prior to 8.5 we kept these keys forever, and it was observed
    %% that in some clusters we were retaining tens of thousands of keys. In
    %% 8.5 (and newer versions) we will perform this action when we remove
    %% the node from the cluster to ensure that the number of these keys does
    %% not grow out of control.
    UuidMap = get_node_uuid_map(Config),
    Wanted = ns_node_disco:nodes_wanted(),
    ValidUuids =
        [dict:fetch(N, UuidMap) || N <- Wanted, dict:is_key(N, UuidMap)],

    %% Sanity check - we should have a uuid key for all nodes in nodes_wanted.
    %% If we ever fail then a retry should eventually work when ns_config pulls
    %% the latest key
    true = length(ValidUuids) =:= length(Wanted),

    MyUuid = uuid(Config),
    {{MyKey, MyVal}, StaleCount, Deletes} =
        process_config_to_delete_stale_local_changes_counters(
          get_kv_map(Config), MyUuid, ValidUuids),

    case StaleCount of
        0 ->
            Deletes;
        _ ->
            NewVal = bump_vclock_by_counter(MyVal, MyUuid, StaleCount),
            [{set, MyKey, NewVal} | Deletes]
    end.

bump_vclock_by_counter(Val, Uuid, StaleCount) ->
    {P, VC} = ns_config:extract_vclock(Val),
    NewVClock = build_vclock(P, bump_node_count(Uuid, VC, StaleCount)),
    [NewVClock | strip_metadata(Val)].


%% This function:
%% a) Notes the Key/Value of this nodes local_changes_count
%% b) Sums the local_changes_count vclock counters for all nodes that are no
%%    longer in the cluster
%% c) Generates an upgrade delete event for every  local_changes_count key that
%%    is no longer in the cluster
%%
%% This function is a little bit overloaded for the sake of efficiency - we are
%% purging stale local_changes_count keys because we've observed that some
%% clusters could grow to have tens of thousands of them. This bloated the
%% config and due to the linear time searching of config snapshots could slow
%% down any readers. As such, we iterate over this in one pass rather than 2
%% or 3.
-spec process_config_to_delete_stale_local_changes_counters(
        map(), uuid(), [uuid()]) ->
          {{term(), term()} | [], non_neg_integer(), [{delete, term()}]}.
process_config_to_delete_stale_local_changes_counters(KVMap, MyUuid,
                                                      ValidUuids) ->
    MyKey = {local_changes_count, MyUuid},
    maps:fold(
      fun ({local_changes_count, U} = K, RawVal,
           {MyVal, Counter, Deletes} = Acc) ->
              case lists:member(U, ValidUuids) of
                  true when U =:= MyUuid ->
                      {{K, RawVal}, Counter, Deletes};
                  true ->
                      %% Still a member of the cluster
                      Acc;
                  false ->
                      case strip_metadata(RawVal) of
                          ?DELETED_MARKER ->
                              %% We've already run an upgrade and deleted these
                              %% keys - don't count them again... probably
                              %% shouldn't happen.
                              Acc;
                          _ ->
                              {_, VC} = extract_vclock(RawVal),
                              {MyVal,
                               Counter + vclock:count_changes(VC),
                               [{delete, K} | Deletes]}
                      end
              end;
          (_, _, Acc) ->
              Acc
      end, {{MyKey, []}, 0, []}, KVMap).

%% We can't merge vclocks here, we'd track a value for every node that had ever
%% been ejected in the cluster in it which would bloat space. Given that the
%% only key that we are writing is our own local_changes_count (that only we
%% should change) we'll just bump the counter in our vclock by that amount
%% instead.
-spec bump_node_count(term(), vclock(), non_neg_integer()) -> vclock().
bump_node_count(Node, VClock, N) ->
    TS = tombstone_agent:vclock_ts(),
    Ctr = case lists:keyfind(Node, 1, VClock) of
              {Node, {C, _}} -> C;
              false -> 0
          end,
    lists:sort(lists:keystore(Node, 1, VClock, {Node, {Ctr + N, TS}})).

%% Remove RemoteNodes from ns_config in a SINGLE transaction:
%%   a) delete every stale {local_changes_count, Uuid} (Uuid not in ValidUuids),
%%   b) delete their {node, N, _} keys,
%%   c) fold the summed count of those stale counters into this node's own
%%      counter (MyUuid) so compute_global_rev does not go backwards.
%%
%% Doing (b) and (c) in one update_with_changes transaction is what makes the
%% rev safe: process_config_to_delete_stale_local_changes_counters/3 and the
%% subsequent do_update_rec/4 both fold the SAME config snapshot (the KVList
%% handed to us by update_with_changes), so the count we compensate is exactly
%% the count we delete - no read-vs-delete skew. Computing the sum from a
%% separate ns_config:get() snapshot and deleting in a later transaction would
%% let the departed counter's replicated value drift between the two reads and
%% drop the rev.
-spec remove_nodes_config_keys([node()], [uuid()], uuid()) -> ok.
remove_nodes_config_keys(RemoteNodes, ValidUuids, MyUuid) ->
    {ok, _} =
        update_with_changes(
          fun (KVMap, UUID) ->
                  {{MyKey, MyVal}, StaleCount, Deletes} =
                      process_config_to_delete_stale_local_changes_counters(
                        KVMap, MyUuid, ValidUuids),
                  StaleKeys = [K || {delete, K} <- Deletes],
                  MyNewVal =
                      case StaleCount of
                          0 -> undefined;
                          _ -> bump_vclock_by_counter(MyVal, MyUuid, StaleCount)
                      end,
                  Result =
                      do_update_rec(
                        fun (Key, _StrippedVal, _VClock, Acc) ->
                                {node_removal_action(Key, RemoteNodes,
                                                     StaleKeys, MyKey,
                                                     MyNewVal),
                                 Acc}
                        end, unused, KVMap, UUID),
                  %% do_update_rec only visits keys already in KVMap, so
                  %% without this the folded-in stale count is dropped and
                  %% the rev goes backwards.
                  case MyNewVal =/= undefined andalso
                      not is_map_key(MyKey, KVMap) of
                      true ->
                          {NewPairs, Erased, NewConfig, NewAcc} = Result,
                          {NewPairs#{MyKey => MyNewVal}, Erased,
                           NewConfig#{MyKey => MyNewVal},
                           NewAcc};
                      false ->
                          Result
                  end
          end),
    ok.

%% Per-key decision for remove_nodes_config_keys/3. StaleKeys and MyKey/MyNewVal
%% are precomputed from the same snapshot this runs over, so the set of counters
%% deleted here matches the sum already folded into MyNewVal exactly.
node_removal_action({node, Node, _}, RemoteNodes, _StaleKeys, _MyKey, _MyNewVal)
  when Node =/= node() ->
    case lists:member(Node, RemoteNodes) of
        true -> delete;
        false -> skip
    end;
node_removal_action(Key, _RemoteNodes, StaleKeys, MyKey, MyNewVal) ->
    case lists:member(Key, StaleKeys) of
        true ->
            delete;
        false when Key =:= MyKey andalso MyNewVal =/= undefined ->
            %% set_initial lets us write with a specific vclock, which we must
            %% do to bump our counter by that of the nodes being removed.
            {set_initial, {MyKey, MyNewVal}};
        false ->
            skip
    end.

-ifdef(TEST).
mock_tombstone_agent() ->
    ok = meck:new(tombstone_agent),
    ok = meck:expect(tombstone_agent, refresh, fun () -> ok end),
    ok = meck:expect(tombstone_agent, vclock_ts, fun() -> 0 end),
    ok = meck:expect(tombstone_agent, purge_ts, fun() -> 0 end).

unmock_tombstone_agent() ->
    ok = meck:unload(tombstone_agent).

%% used in test/ns_config_tests.erl
test_setup(KVMap) ->
    (catch ets:new(ns_config_ets_dup, [public, set, named_table])),
    ets:delete_all_objects(ns_config_ets_dup),
    update_ets_dup(KVMap).

all_test_() ->
    {setup,
     fun mock_tombstone_agent/0,
     fun (_) ->
             unmock_tombstone_agent()
     end,
     [{spawn, [{"test_update_config", fun test_update_config/0},
               {"test_set_kvlist", fun test_set_kvlist/0},
               {"test_compute_global_rev_deleted_keys",
                fun test_compute_global_rev_deleted_keys/0},
               {"test_upgrade_config_vclock_descends",
                fun test_upgrade_config_vclock_descends/0},
               {"test_upgrade_config_delete_not_resurrected",
                fun test_upgrade_config_delete_not_resurrected/0}]},
      {spawn,
       {foreach, fun setup_with_saver/0, fun teardown_with_saver/1,
        [{"test_with_saver_stop", fun test_with_saver_stop/0},
         {"test_clear", fun test_clear/0},
         {"test_with_saver_set_and_stop", fun test_with_saver_set_and_stop/0},
         {"test_clear_with_concurrent_save",
          fun test_clear_with_concurrent_save/0},
         {"test_local_changes_count", fun test_local_changes_count/0},
         {"test_upgrade_config_explicitly",
          fun test_upgrade_config_explicitly/0},
         {"test_config_upgrade_to_85",
          fun test_config_upgrade_to_85/0},
         {"test_remove_nodes_config_keys_announces_unique_keys",
          fun test_remove_nodes_config_keys_announces_unique_keys/0}]}},

      {spawn, ?_test(test_upgrade_config_with_many_upgrades())},
      {spawn, ?_test(test_upgrade_config_vclocks())},
      {spawn, make_upgrade_config_test_spec()}
     ]}.


%% #config{} holding the given dynamic KVMap
mk_config(KVMap) ->
    mk_config(KVMap, #config{}).

mk_config(KVMap, Config) ->
    set_config_dynamic(Config, KVMap).

test_update_config() ->
    ?assertConfigEqualsMap(#{test => 1},
                           update_config_key(test, 1, #{}, <<"uuid">>)),
    ?assertConfigEqualsMap(#{test => 1,
                             foo => [{k, 1}, {v, 2}],
                             xar => true},
                           update_config_key(test, 1,
                                             #{foo => [{k, 1}, {v, 2}],
                                               xar => true,
                                               test => [{a, b}, {c, d}]},
                                             <<"uuid">>)).

test_set_kvlist() ->
    {NewPairs, #{foo := FooVal,
                 bar := BarVal,
                 baz := BazVal} = Map} =
        set_kvlist([{bar, false},
                    {foo, [{suba, a}, {subb, b}]}],
                   #{baz => [{nothing, false}],
                     foo => [{suba, undefined}, {subb, unlimited}]},
                   <<"uuid">>, #{}),
    ?assertEqual(2, maps:size(NewPairs)),
    ?assertEqual(3, maps:size(Map)),
    ?assertConfigEqualsMap(NewPairs, #{foo => FooVal, bar => false}),
    ?assertMatch([{'_vclock', [{<<"uuid">>, _}]}, {suba, a}, {subb, b}],
                 FooVal),
    ?assertMatch([{'_vclock', _} | false], BarVal),
    ?assertMatch([{nothing, false}], BazVal).

send_config(Config, _DekSnapshot, Pid) ->
    Ref = erlang:make_ref(),
    Pid ! {saving, Ref, Config, self()},
    receive
        {Ref, Reply} ->
            Reply
    end.

setup_with_saver() ->
    {ok, _} = gen_event:start_link({local, ns_config_events}),
    {ok, _} = gen_event:start_link({local, ns_config_events_local}),
    Parent = self(),
    %% we don't want to kill this process when ns_config server dies,
    %% but we wan't to kill ns_config process when this process dies
    proc_lib:start(
      erlang, apply,
      [fun () ->
               Cfg0 = #config{
                         policy_mod = ns_config_default,
                         saver_mfa = {?MODULE, send_config,
                                      [save_config_target]},
                         upgrade_config_fun = fun upgrade_config/1,
                         uuid = testuuid},
               Cfg = mk_config(
                       #{config_version =>
                             ns_config_default:get_current_version(),
                         a => [{b, 1}, {c, 2}],
                         d => 3,
                         {local_changes_count, testuuid} => []}, Cfg0),
               {ok, _} = start_link({with_state, Cfg}),
               MRef = erlang:monitor(process, Parent),

               proc_lib:init_ack(self()),

               receive
                   {'DOWN', MRef, _, _, _} ->
                       ?debugFmt("Commiting suicide~n", []),
                       exit(death)
               end
       end, []]).

kill_and_wait(undefined) -> ok;
kill_and_wait(Pid) ->
    (catch erlang:unlink(Pid)),
    exit(Pid, kill),
    MRef = erlang:monitor(process, Pid),
    receive
        {'DOWN', MRef, _, _, _} -> ok
    end.

teardown_with_saver(_) ->
    kill_and_wait(whereis(ns_config)),
    kill_and_wait(whereis(ns_config_events)),
    kill_and_wait(whereis(ns_config_events_local)),
    ok.

fail_on_incoming_message() ->
    receive
        X ->
            exit({i_dont_expect_anything, X})
    after
        0 -> ok
    end.

test_with_saver_stop() ->
    do_test_with_saver(fun (_Pid) ->
                               gen_server:cast(?MODULE, stop)
                       end,
                       fun () ->
                               ok
                       end).

test_with_saver_set_and_stop() ->
    do_test_with_saver(fun (_Pid) ->
                               %% check that pending_more_save is false
                               Cfg1 = ns_config:get(),
                               ?assertEqual(false, Cfg1#config.pending_more_save),

                               %% send last mutation
                               set(d, 10),

                               %% check that pending_more_save is false
                               Cfg2 = ns_config:get(),
                               ?assertMatch({true, _},
                                            Cfg2#config.pending_more_save),

                               %% and kill ns_config
                               gen_server:cast(?MODULE, stop)
                       end,
                       fun () ->
                               %% wait for last save request and confirm it
                               receive
                                   {saving, Ref, _Conf, Pid} ->
                                       Pid ! {Ref, ok};
                                   X ->
                                       exit({unexpected_message, X})
                               end,
                               ok
                       end).

do_test_with_saver(KillerFn, PostKillerFn) ->
    erlang:process_flag(trap_exit, true),
    true = erlang:register(save_config_target, self()),

    ?assertEqual({value, 3}, search(d)),
    ?assertEqual(2, search_prop(ns_config:get(), a, c)),

    set(d, 4),

    {NewConfig1, Ref1, Pid1} = receive
                                   {saving, R, C, P} -> {C, R, P}
                               end,

    fail_on_incoming_message(),

    ?assertEqual({value, 4}, search(NewConfig1, d)),

    set(d, 5),

    %% ensure that save request is not sent while first is not yet
    %% complete
    fail_on_incoming_message(),

    %% and actually check that pending_more_save is true
    Cfg1 = ns_config:get(),
    ?assertMatch({true, _}, Cfg1#config.pending_more_save),

    %% now signal save completed
    Pid1 ! {Ref1, ok},

    %% expect second save request immediately
    {_, Ref2, Pid2} = receive
                          {saving, R1, C1, P1} -> {C1, R1, P1}
                      end,

    Cfg2 = ns_config:get(),
    ?assertEqual(false, Cfg2#config.pending_more_save),

    Pid = whereis(ns_config),
    erlang:monitor(process, Pid),

    %% send termination request, but before completing second save
    %% request
    KillerFn(Pid),

    fail_on_incoming_message(),

    %% now confirm second save
    Pid2 ! {Ref2, ok},

    PostKillerFn(),

    %% await ns_config death
    receive
        {'DOWN', _MRef, process, Pid, Reason} ->
            ?assertEqual(shutdown, Reason)
    end,

    %% make sure there are no unhandled messages
    fail_on_incoming_message(),

    ok.

test_clear() ->
    erlang:process_flag(trap_exit, true),
    true = erlang:register(save_config_target, self()),

    ?assertEqual({value, 3}, search(d)),
    ?assertEqual(2, search_prop(ns_config:get(), a, c)),

    set(d, 4),

    NewConfig1 = receive
                     {saving, Ref1, C, Pid1} ->
                         Pid1 ! {Ref1, ok},
                         C
                 end,

    fail_on_incoming_message(),

    ?assertEqual({value, 4}, search(NewConfig1, d)),

    %% clear/1 blocks on saver, so we need concurrency here
    Clearer = spawn_link(fun () -> clear([]) end),

    %% make sure we're saving correctly cleared config
    receive
        {saving, Ref2, NewConfig2, Pid2} ->
            Pid2 ! {Ref2, ok},
            ?assertMatch([{{node, _, uuid}, _}],
                         get_kv_list_with_config(NewConfig2))
    end,

    receive
        {'EXIT', Clearer, normal} -> ok
    end,

    fail_on_incoming_message(),

    %% now verify that ns_config was re-inited. In our case this means
    %% returning to original config
    ?assertEqual({value, 3}, search(d)),
    ?assertEqual(2, search_prop(ns_config:get(), a, c)).

test_clear_with_concurrent_save() ->
    erlang:process_flag(trap_exit, true),
    true = erlang:register(save_config_target, self()),

    ?assertEqual({value, 3}, search(d)),
    ?assertEqual(2, search_prop(ns_config:get(), a, c)),

    set(d, 4),

    %% don't reply right now
    {NewConfig1, Pid1, Ref1} = receive
                                   {saving, R1, C, P1} ->
                                       {C, P1, R1}
                               end,

    fail_on_incoming_message(),

    ?assertEqual({value, 4}, search(NewConfig1, d)),

    %% clear/1 blocks on saver, so we need concurrency here
    Clearer = spawn_link(fun () -> clear([]) end),

    %% this is racy, but don't know how to test other process waiting
    %% on reply from us
    timer:sleep(300),

    %% now assuming ns_config is waiting on us already, reply on first
    %% save request
    fail_on_incoming_message(),
    Pid1 ! {Ref1, ok},

    %% make sure we're saving correctly cleared config
    receive
        {saving, Ref2, NewConfig2, Pid2} ->
            Pid2 ! {Ref2, ok},
            ?assertMatch([{{node, _, uuid}, _}],
                         get_kv_list_with_config(NewConfig2))
    end,

    receive
        {'EXIT', Clearer, normal} -> ok
    end,

    fail_on_incoming_message(),

    %% now verify that ns_config was re-inited. In our case this means
    %% returning to original config
    ?assertEqual({value, 3}, search(d)),
    ?assertEqual(2, search_prop(ns_config:get(), a, c)).

test_local_changes_count() ->
    erlang:process_flag(trap_exit, true),
    true = erlang:register(save_config_target, self()),

    ?assertEqual({value, 3}, search(d)),
    ?assertEqual({value, 3}, search(ns_config:get(), d)),

    ?assertEqual(0, compute_global_rev(latest())),
    ?assertEqual(0, compute_global_rev(ns_config:get())),

    ?assertEqual([], read_key_fast({local_changes_count, testuuid}, undefined)),

    set(d, 4),

    receive
        {saving, Ref1, _C, Pid1} ->
            Pid1 ! {Ref1, ok}
    end,

    fail_on_incoming_message(),

    ?assertEqual(1, compute_global_rev(latest())),
    ?assertEqual(1, compute_global_rev(ns_config:get())),

    {value, [], {0, VC}} = search_with_vclock(ns_config:get(),
                                              {local_changes_count, testuuid}),
    ?assertEqual(1, vclock:count_changes(VC)),

    ok.

%% End-to-end coverage of config_upgrade_to_85/1 driven through
%% upgrade_config_explicitly/1: seed local_changes_count counters for two
%% departed nodes, upgrade, and verify that:
%%   a) the departed counters are removed,
%%   b) their counts are rolled into this node's counter so the exposed rev
%%      does not go backwards, and
%%   c) this node's vclock stays a single component - the stale counts are
%%      summed into our own counter rather than merged in as extra components,
%%      so the vclock size is bounded by the live-node count regardless of how
%%      many nodes have ever departed.
test_config_upgrade_to_85() ->
    true = erlang:register(save_config_target, self()),
    Ack = fun () -> receive {saving, R, _C, P} -> P ! {R, ok} end end,

    Stale1 = <<"stale-uuid-1">>,
    Stale2 = <<"stale-uuid-2">>,

    %% Make this node's uuid (testuuid) discoverable via {node, _, uuid} and (by
    %% mocking nodes_wanted below) the only wanted node, so the seeded uuids
    %% look like departed nodes.
    set_initial({node, node(), uuid}, testuuid),
    Ack(),

    %% Seed local_changes_count keys for two departed nodes with non-trivial
    %% counts under their OWN uuids (so the vclocks genuinely add when merged,
    %% and dwarf the couple of incidental bumps the upgrade itself makes).
    Stale1V = [{'_vclock', [{Stale1, {50, 0}}]}],
    Stale2V = [{'_vclock', [{Stale2, {70, 0}}]}],
    set_initial({local_changes_count, Stale1}, Stale1V),
    Ack(),
    set_initial({local_changes_count, Stale2}, Stale2V),
    Ack(),

    meck:new(ns_node_disco, [passthrough]),
    try
        meck:expect(ns_node_disco, nodes_wanted, fun () -> [node()] end),

        ?assertMatch({value, _, _},
                     search_with_vclock(ns_config:get(),
                                        {local_changes_count, Stale1})),
        RevBefore = compute_global_rev(ns_config:get()),

        ?assertEqual(ok,
                     upgrade_config_explicitly(config_upgrade_to_85(_))),
        Ack(),

        RevAfter = compute_global_rev(ns_config:get()),

        %% The departed counters are removed...
        ?assertEqual(false,
                     search(ns_config:get(), {local_changes_count, Stale1})),
        ?assertEqual(false,
                     search(ns_config:get(), {local_changes_count, Stale2})),

        %% ...and their counts rolled into this node's counter, so the rev must
        %% not go backwards.
        ?assert(RevAfter >= RevBefore),

        %% ...by summing into our own counter, NOT by merging the departed
        %% nodes' vclock components in. This node's vclock must stay a single
        %% component (itself) - if we had merged, it would carry a component per
        %% departed node (3 here: testuuid + Stale1 + Stale2).
        {value, _, {_P, MyVC}} =
            search_with_vclock(ns_config:get(),
                               {local_changes_count, testuuid}),
        ?assertEqual(1, length(MyVC)),
        ?assertMatch([{testuuid, _}], MyVC)
    after
        meck:unload(ns_node_disco)
    end,

    ok.

%% Ejecting a node sets this node's own counter in the same transaction that
%% bumps it, so the key must still be announced once, as ns_config_rep dies on
%% a key it is handed twice
test_remove_nodes_config_keys_announces_unique_keys() ->
    true = erlang:register(save_config_target, self()),
    Ack = fun () -> receive {saving, R, _C, P} -> P ! {R, ok} end end,

    Departed = 'other@host',
    DepartedUuid = <<"departed-uuid">>,

    set_initial({node, Departed, rest}, [{port, 8091}]),
    Ack(),
    %% A non-trivial count under the departed node's own uuid, so it is stale
    %% and gets folded into ours rather than skipped
    set_initial({local_changes_count, DepartedUuid},
                [{?METADATA_VCLOCK, [{DepartedUuid, {50, 0}}]}]),
    Ack(),

    Self = self(),
    Subscription =
        ns_pubsub:subscribe_link(ns_config_events_local,
                                 fun (Keys) -> Self ! {announced, Keys} end),
    try
        ok = remove_nodes_config_keys([Departed], [testuuid], testuuid),
        Ack(),

        Announced =
            receive
                {announced, Keys} -> Keys
            after 1000 ->
                    exit(no_announcement)
            end,

        ?assertEqual([], Announced -- lists:usort(Announced)),

        %% Check the transaction set our counter and deleted the departed
        %% node's keys, so the assertion above is about the right key list
        ?assert(lists:member({local_changes_count, testuuid}, Announced)),
        ?assert(lists:member({local_changes_count, DepartedUuid}, Announced)),
        ?assert(lists:member({node, Departed, rest}, Announced))
    after
        ok = ns_pubsub:unsubscribe(Subscription)
    end,

    ok.

%% Basic coverage of upgrade_config_explicitly/1: an upgrader that sets one key
%% and deletes another should have both changes reflected in the config after
%% the upgrade. do_upgrade_config re-invokes the upgrader until it returns no
%% changes, so it must stop once its change has been applied - here, once the
%% new key exists.
test_upgrade_config_explicitly() ->
    true = erlang:register(save_config_target, self()),

    %% Sanity (initial config from setup_with_saver): the key we delete (a) is
    %% present, and the key we set (new_key) is absent.
    ?assertMatch({value, _}, search(a)),
    ?assertEqual(false, search(new_key)),

    Upgrader =
        fun (Config) ->
                case search(Config, new_key) of
                    false ->
                        [{set, new_key, <<"hello">>}, {delete, a}];
                    _ ->
                        []
                end
        end,
    ok = upgrade_config_explicitly(Upgrader),

    %% The upgrade persists the change; ack the save as the registered target.
    receive
        {saving, Ref, _C, Pid} ->
            Pid ! {Ref, ok}
    end,
    fail_on_incoming_message(),

    %% The set key now holds the new value; the deleted key is gone.
    ?assertEqual({value, <<"hello">>}, search(new_key)),
    ?assertEqual(false, search(a)),

    ok.

%% Whatever vclock the upgrader stamps on the value it returns, upgrade_vclock/3
%% must descend from the one in the config, or a node still holding the old
%% value reverts the upgrade on replication
test_upgrade_config_vclock_descends() ->
    UUID = <<"local">>,
    OldClock = [{UUID, {10, 0}}],
    WithVClock = fun (V, Clock) -> [{?METADATA_VCLOCK, Clock} | V] end,

    Upgrade = fun (V) ->
                      fun (Cfg) ->
                              case search(Cfg, k) of
                                  {value, [{setting, new}]} -> [];
                                  _ -> [{set, k, V}]
                              end
                      end
              end,

    Run = fun (Cfg, V) ->
                  U = Upgrade(V),
                  {value, Stored} =
                      search_raw(do_upgrade_config(Cfg, U(Cfg), U), k),
                  ?assertEqual([{setting, new}], strip_metadata(Stored)),
                  Stored
          end,

    OldV = WithVClock([{setting, old}], OldClock),
    Config = mk_config(#{k => OldV}, #config{uuid = UUID}),

    %% The three shapes an upgrader can hand back: the value carrying the clock
    %% already in the config, carrying one 8 changes behind it as it would if
    %% built from a stale copy, and carrying no clock at all
    Returned = [WithVClock([{setting, new}], OldClock),
                WithVClock([{setting, new}], [{UUID, {2, 0}}]),
                [{setting, new}]],

    lists:foreach(
      fun (V) ->
              Stored = Run(Config, V),

              %% All three continue the config's clock rather than the returned
              %% one, so each strictly descends from the value it replaced
              ?assertEqual({0, [{UUID, {11, 0}}]}, extract_vclock(Stored)),
              {_, Clock} = extract_vclock(Stored),
              ?assert(vclock:descends(Clock, OldClock)),
              ?assertEqual(false, vclock:descends(OldClock, Clock)),

              %% ...and so wins against the old value replicated back in
              ?assertEqual(Stored, merge_values(k, OldV, Stored))
      end, Returned),

    %% The purge timestamp has to come from the value being replaced too, as
    %% merge_values/2 compares vclocks only where the two purge timestamps match
    PurgedV = [{?METADATA_VCLOCK, 5, OldClock} | [{setting, old}]],
    PurgedCfg = mk_config(#{k => PurgedV}, #config{uuid = UUID}),
    PurgedStored = Run(PurgedCfg, [{setting, new}]),
    ?assertEqual({5, [{UUID, {11, 0}}]}, extract_vclock(PurgedStored)),
    ?assertEqual(PurgedStored,
                 merge_values(k, PurgedV, PurgedStored)).

%% A delete from an upgrader reaches upgrade_vclock/3 as ?DELETED_MARKER, which
%% carries no clock of its own, so the tombstone has to descend from the value
%% it buries or the key comes back on replication
test_upgrade_config_delete_not_resurrected() ->
    UUID = <<"local">>,
    OldClock = [{UUID, {10, 0}}],

    OldV = [{?METADATA_VCLOCK, OldClock}, {setting, old}],
    Config = mk_config(#{k => OldV}, #config{uuid = UUID}),

    U = fun (Cfg) ->
                case search(Cfg, k) of
                    false -> [];
                    _ -> [{delete, k}]
                end
        end,
    {value, Tombstone} = search_raw(do_upgrade_config(Config, U(Config), U), k),
    ?assertEqual(?DELETED_MARKER, strip_metadata(Tombstone)),

    %% The tombstone continues the clock of the value it deletes
    ?assertEqual({0, [{UUID, {11, 0}}]}, extract_vclock(Tombstone)),
    {_, Clock} = extract_vclock(Tombstone),
    ?assert(vclock:descends(Clock, OldClock)),
    ?assertEqual(false, vclock:descends(OldClock, Clock)),

    %% ...so the live value replicated back in loses and the key stays deleted
    Merged= merge_values(k, OldV, Tombstone),
    ?assertEqual(?DELETED_MARKER, strip_metadata(Merged)).

%% Covers how the two global-rev computations treat DELETED (tombstoned)
%% local_changes_count keys: the pre-8.5 version counts them (its historical
%% behaviour), while compute_global_rev/1 skips them - which is what lets us
%% delete stale counters on ejection/compat upgrade without the rev going
%% backwards.
test_compute_global_rev_deleted_keys() ->
    U1 = <<"uuid1">>,
    U2 = <<"uuid2">>,

    %% A live counter with vclock count 1.
    Live = attach_vclock([], U1),
    ?assertEqual([], strip_metadata(Live)),
    {_, LiveVC} = extract_vclock(Live),
    ?assertEqual(1, vclock:count_changes(LiveVC)),

    %% A deleted counter with vclock count 2, built exactly as
    %% ns_config:delete/1 would (increment_vclock/3 over ?DELETED_MARKER).
    Deleted = increment_vclock(?DELETED_MARKER, attach_vclock([], U2), U2),
    ?assertEqual(?DELETED_MARKER, strip_metadata(Deleted)),
    {_, DeletedVC} = extract_vclock(Deleted),
    ?assertEqual(2, vclock:count_changes(DeletedVC)),

    Cfg = mk_config(_),
    LiveKV = #{{local_changes_count, U1} => Live},
    DeletedKV = #{{local_changes_count, U2} => Deleted},

    %% No deleted keys present: both versions agree.
    ?assertEqual(1, compute_global_rev_pre_85(Cfg(LiveKV))),
    ?assertEqual(1, compute_global_rev(Cfg(LiveKV))),

    %% Only a deleted key: pre-8.5 counts it (2), the current version
    %% skips it (0).
    ?assertEqual(2, compute_global_rev_pre_85(Cfg(DeletedKV))),
    ?assertEqual(0, compute_global_rev(Cfg(DeletedKV))),

    %% Mixed: pre-8.5 counts both (1 + 2), the current version counts only
    %% the live key (1).
    ?assertEqual(3,
                 compute_global_rev_pre_85(Cfg(maps:merge(LiveKV, DeletedKV)))),
    ?assertEqual(1,
                 compute_global_rev(Cfg(maps:merge(LiveKV, DeletedKV)))),

    %% Empty config: both are 0.
    ?assertEqual(0, compute_global_rev_pre_85(Cfg(#{}))),
    ?assertEqual(0, compute_global_rev(Cfg(#{}))),

    ok.

upgrade_config_case(InitialList, Changes, ExpectedList) ->
    Upgrader = fun (_) -> [] end,
    upgrade_config_case(InitialList, Changes, ExpectedList, Upgrader).

upgrade_config_case(InitialList, Changes, ExpectedList, Upgrader) ->
    Config = mk_config(maps:from_list(InitialList)),
    UpgradedConfig = do_upgrade_config(Config,
                                       Changes,
                                       Upgrader),
    StrippedUpgradedConfig = lists:map(fun ({K, V}) ->
                                               {K, strip_metadata(V)}
                                       end,
                                       get_kv_list_with_config(
                                         UpgradedConfig)),
    ?assertEqual(lists:sort(ExpectedList),
                 lists:sort(StrippedUpgradedConfig)).

upgrade_config_testgen(InitialList, Changes, ExpectedList) ->
    Title = iolist_to_binary(io_lib:format("~p + ~p = ~p~n", [InitialList, Changes, ExpectedList])),
    {Title,
     fun () -> upgrade_config_case(InitialList, Changes, ExpectedList) end}.

make_upgrade_config_test_spec() ->
    T = [{[{a, 1}, {b, 2}], [{set, a, 2}, {set, c, 3}], [{a, 2}, {b, 2}, {c, 3}]},
         {[{b, 2}, {a, 1}], [{set, a, 2}, {set, c, 3}], [{a, 2}, {b, 2}, {c, 3}]},
         {[{b, 2}, {a, [{key1, "asd"}, {key2, "ffd"}]}, {c, 0}],
          [{set, a, [{key1, "new"}, {key2, "newff"}]}, {set, c, 3}],
          [{a, [{key1, "new"}, {key2, "newff"}]}, {b, 2}, {c, 3}]}
        ],
    [upgrade_config_testgen(I, C, E) || {I,C,E} <- T].

test_upgrade_config_vclocks() ->
    Config = mk_config(#{{node, node(), a} => 1,
                         unchanged => 2,
                         b => 2,
                         {node, node(), c} => attach_vclock(1, <<"uuid">>)},
                       #config{uuid = <<"uuid">>}),
    Changes = [{set, {node, node(), a}, 2},
               {set, b, 4},
               {set, {node, node(), c}, [3]},
               {set, d, [4]}],
    Upgrader = fun (_) -> [] end,
    UpgradedConfig = do_upgrade_config(Config, Changes, Upgrader),

    Get = fun (Config1, K) ->
                  {value, Value} = search_raw(Config1, K),
                  Value
          end,

    ?assertMatch({0, [{<<"uuid">>, {_, _}}]},
                 extract_vclock(Get(UpgradedConfig, {node, node(), a}))),
    ?assertMatch({0, []},
                 extract_vclock(Get(UpgradedConfig, unchanged))),
    ?assertMatch({0, [{<<"uuid">>, {_, _}}]},
                 extract_vclock(Get(UpgradedConfig, b))),
    ?assertMatch({0, [{<<"uuid">>, {_, _}}]},
                 extract_vclock(Get(UpgradedConfig, {node, node(), c}))),
    ?assertMatch({0, [{<<"uuid">>, {_, _}}]},
                 extract_vclock(Get(UpgradedConfig, d))).

test_upgrade_config_with_many_upgrades() ->
    Initial = [{a, 1}],
    Ref = make_ref(),
    self() ! {Ref, [{set, a, 2}]},
    self() ! {Ref, [{set, a, 3}]},
    self() ! {Ref, []},
    Upgrader = fun (_) ->
                       receive
                           {Ref, X} -> X
                       end
               end,
    upgrade_config_case(Initial, Upgrader(any), [{a, 3}], Upgrader),
    receive
        X ->
            erlang:error({unexpected_message, X})
    after 0 ->
            ok
    end.

update_renamed_key_test_() ->
    {setup, fun mock_tombstone_agent/0, fun (_) -> unmock_tombstone_agent() end,
     fun update_renamed_key/0}.

update_renamed_key() ->
    Old = #{a => 1, c => 3, d => 4},
    %% The order the keys are processed in isn't defined, so the cases are
    %% built from it
    [First, Second, Third] = maps:keys(Old),
    #{First := V1, Second := V2, Third := V3} = Old,
    lists:foreach(
      fun ({Renames, Expected}) ->
              Rename = fun (K, V, _VClock, Acc) ->
                               case maps:find(K, Renames) of
                                   {ok, NewK} -> {{update, {NewK, V}}, Acc};
                                   error -> {skip, Acc}
                               end
                       end,
              {NewPairs, Erased, NewConfig, _} =
                  do_update_rec(Rename, undefined, Old, <<"uuid">>),
              ?assertEqual(lists:sort(Expected),
                           lists:sort([{K, strip_metadata(V)} ||
                                          {K, V} <- maps:to_list(NewConfig)])),

              test_setup(Old),
              apply_changes_to_ets_dup(NewPairs, Erased, NewConfig),
              ?assertEqual(lists:sort(Expected),
                           lists:sort([{K, V} || K <- [new | maps:keys(Old)],
                                                 {value, V} <- [search(K)]]))
      end,
      %% First is renamed away and then renamed into
      [{#{First => new, Second => First},
        [{new, V1}, {First, V2}, {Third, V3}]},
       %% Second is overwritten by First before it is renamed
       {#{First => Second, Second => new},
        [{Second, V1}, {Third, V3}]}]).

search_renamed_node_test() ->
    Before = #{{node, old, key} => {old, value}},
    After = #{{node, new, key} => {new, value}},
    Both = #{{node, old, key} => {old, stale},
             {node, new, key} => {new, value}},
    %% Searches both the given config and the current one (ns_config_ets_dup)
    Check = fun (Expected, Config, Key) ->
                    ?assertEqual(Expected, search(Config, Key)),
                    test_setup(Config),
                    ?assertEqual(Expected, search(Key))
            end,
    Check(false, Before, {node, new, key}),

    ets:new(dist_manager, [set, named_table, public]),
    try
        ets:insert(dist_manager, {rename_txn, self(), old, new}),
        Check({value, {new, value}}, Before, {node, new, key}),
        Check({value, {old, value}}, After, {node, old, key}),
        ?assertEqual({value, {old, value}},
                     search_renamed_node(search_config(Both, _),
                                         {node, old, key})),
        Check(false, Before, {node, nonode@nohost, key}),
        Check(false, After, {node, new, missing}),
        Check(false, After, {node, other, key})
    after
        ets:delete(dist_manager)
    end,

    Check(false, Before, {node, node(), key}),
    NotFound = fun (_) -> false end,
    ?assertEqual(retry, search_renamed_node(NotFound, {node, node(), key})),
    ?assertEqual(false, search_renamed_node(NotFound, {node, other, key})).

get_key_ids_in_use_during_unencrypted_save_test() ->
    Cfg = initiate_save_config(
            #config{saver_mfa = {?MODULE, do_not_save_config, []},
                    supports_encryption = false}),
    ?assertMatch({reply, {ok, [undefined]}, _},
                 handle_call(get_key_ids_in_use, from,
                             Cfg#config{key_ids_in_use = {ok, []}})).

merge_values_test_() ->
    {timeout, 100, fun merge_values_test__/0}.

merge_values_test__() ->
    mock_timestamp(
      fun () ->
              with_touched_keys(
                fun () ->
                        lists:foreach(
                          fun (_I) ->
                                  merge_values_test_iter()
                          end, lists:seq(1, 1000))
                end)
      end).

mock_timestamp(Body) ->
    Tid = ets:new(none, [public]),
    true = ets:insert_new(Tid, {counter, 0}),
    ok = meck:new(tombstone_agent),

    try
        ok = meck:expect(tombstone_agent, purge_ts, fun() -> 0 end),
        ok = meck:expect(tombstone_agent, vclock_ts,
                         fun () ->
                                 [{counter, Count}] = ets:lookup(Tid, counter),
                                 NewCount = case rand:uniform() < 0.3 of
                                                true ->
                                                    Count + 1;
                                                false ->
                                                    Count
                                            end,
                                 true = ets:insert(Tid, {counter, NewCount}),
                                 Count
                         end),
        Body()
    after
        meck:unload(),
        ets:delete(Tid)
    end.

mutate(Value, Nodes) ->
    N = length(Nodes),
    ManyNodes = lists:concat(lists:duplicate(N, Nodes)),
    Mutations = lists:sublist(misc:shuffle(ManyNodes), N),

    lists:foldl(
      fun (Node, V) ->
              increment_vclock(V, V, Node)
      end, Value, Mutations).

merge_values_helper(RP, LP) ->
    merge_values(key, RP, LP).

merge_values_test_iter() ->
    Nodes = [a,b,c,d,e],

    LocalValue = mutate(rand:uniform(10), Nodes),
    RemoteValue = mutate(rand:uniform(10), Nodes),

    R0 = merge_values_helper(RemoteValue, LocalValue),
    R1 = merge_values_helper(LocalValue, RemoteValue),
    ?assertEqual(R0, R1),

    R2 = merge_values_helper(RemoteValue, LocalValue),
    R3 = merge_values_helper(LocalValue, RemoteValue),
    ?assertEqual(R2, R3),

    %% merge result is independent on the node and the time
    %% when merge was done
    ?assertEqual(R0, R2).
-endif.

do_update_with_changes(Fun, OldMap, UUID) ->
    try Fun(OldMap, UUID) of
        {Changed, Config} ->
            {ok, Changed, [], Config, ok};
        {Changed, Erased, Config} ->
            {ok, Changed, Erased, Config, ok};
        {Changed, Erased, Config, Acc} ->
            {ok, Changed, Erased, Config, {ok, Acc}}
    catch
        T:E:Stacktrace ->
            ?log_error("Failed to update config: ~p~nStacktrace: ~n~p",
                       [{T, E}, Stacktrace]),
            {error, {T, E, Stacktrace}}
    end.

drop_deletes(Map) when is_map(Map) ->
    Deletes = maps:fold(
                fun(Key, Value, Deleted) ->
                        case strip_metadata(Value) of
                            ?DELETED_MARKER ->
                                [Key | Deleted];
                            _ ->
                                Deleted
                        end
                end, [], Map),
    %% Only compute a new map if there are any deletes
    case Deletes of
        [] ->
            {Deletes, Map};
        _ ->
            {Deletes, maps:without(Deletes, Map)}
    end.

update_key_in_txn(Key, Fun) ->
    ns_config:run_txn(
        fun (Cfg, Set) ->
            V = ns_config:search(Cfg, Key),
            case Fun(V) of
                {commit, NewValue} ->
                    {commit, Set(Key, NewValue, Cfg)};
                {abort, Something} ->
                    {abort, Something}
            end
        end).

update_if_unchanged(Key, OldValue, NewValue) ->
    case update_key_in_txn(
           Key,
           fun ({value, Cur}) when Cur == OldValue ->
                   {commit, NewValue};
               (_) ->
                   {abort, changed}
           end) of
        {commit, _} -> ok;
        retry_needed -> {error, retry_needed};
        {abort, changed} -> {error, changed}
    end.

update_keys_in_use(#config{init = {full, _, _, _}} = State) ->
    case ns_config:search(State, directory) of
        {value, DirPath} ->
            CfgPath = dynamic_config_path(DirPath),
            State#config{key_ids_in_use = cb_crypto:get_file_dek_ids(CfgPath)};
        false ->
            State#config{key_ids_in_use = {error, no_directory}}
    end;
update_keys_in_use(#config{} = State) ->
    State#config{key_ids_in_use = {error, not_supported}}.

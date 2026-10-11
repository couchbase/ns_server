%% @author Couchbase <info@couchbase.com>
%% @copyright 2026-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.
%%
%% @doc Points ERL_CRASH_DUMP of the local erlang VMs (babysitter, ns_server
%% and ns_couchdb) to the cluster wide crash dump directory. The VM reads
%% ERL_CRASH_DUMP only when writing a dump, so changing it at runtime is
%% enough. If the directory is not usable on this node, the default location
%% is used. The directory is rechecked periodically.
-module(crash_dump_mgr).

-behaviour(gen_server).

-include("ns_common.hrl").
-include_lib("kernel/include/file.hrl").

%% API
-export([start_link/0,
         get_dir/0,
         check_dir_on_nodes/2]).

%% RPC from ns_server node
-export([set_local_dump_path/1]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

-define(RPC_TIMEOUT, ?get_timeout(rpc, 5000)).
-define(CHECK_TIMEOUT, ?get_timeout(check, 5000)).
-define(RECHECK_INTERVAL, ?get_param(recheck_interval, 60000)).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec get_dir() -> string() | undefined.
get_dir() ->
    case ns_config:read_key_fast(crash_dump_dir, undefined) of
        undefined ->
            undefined;
        %% A binary, so internalSettings returns it as a JSON string
        Bin ->
            unicode:characters_to_list(Bin)
    end.

%% Returns the nodes where Dir can't be used or that couldn't be checked,
%% along with the problems.
-spec check_dir_on_nodes([node()], string()) -> [{node(), term()}].
check_dir_on_nodes(Nodes, Dir) ->
    {_Good, Bad} =
        misc:multi_call(Nodes, ?MODULE, {check_dir, Dir}, ?CHECK_TIMEOUT,
                        fun (ok) -> true;
                            ({error, Reason}) -> {false, {dir, Reason}};
                            (_) -> false
                        end),
    lists:map(
      fun ({_N, {dir, _}} = Problem) ->
              Problem;
          %% Says nothing about the directory, e.g. the node is down
          ({N, Error}) ->
              ?log_warning("Failed to check erlang crash dump directory ~p "
                           "on ~p: ~p", [Dir, N, Error]),
              {N, unknown}
      end, Bad).

%% gen_server callbacks
init([]) ->
    ets:new(?MODULE, [named_table, protected, set]),
    chronicle_compat_events:notify_if_key_changes([crash_dump_dir], apply_dir),
    self() ! apply_dir,
    {ok, #{timer => undefined}}.

%% called remotely by check_dir_on_nodes/2
handle_call({check_dir, Dir}, _From, State) ->
    {reply, check_dir(Dir), State};
handle_call(Request, _From, State) ->
    ?log_warning("Unexpected call: ~p", [Request]),
    {reply, unhandled, State}.

handle_cast(Msg, State) ->
    ?log_warning("Unexpected cast: ~p", [Msg]),
    {noreply, State}.

handle_info(apply_dir, #{timer := TRef} = State) ->
    %% Cancel before flushing, so the timer can't fire in between
    TRef =:= undefined orelse erlang:cancel_timer(TRef),
    misc:flush(apply_dir),
    apply_dir(),
    %% Catches the directory going away or becoming usable
    NewTRef = erlang:send_after(?RECHECK_INTERVAL, self(), apply_dir),
    {noreply, State#{timer => NewTRef}};
handle_info(Info, State) ->
    ?log_warning("Unexpected message: ~p", [Info]),
    {noreply, State}.

%% Internal functions
check_dir(Dir) ->
    case file:read_file_info(Dir) of
        {ok, #file_info{type = directory}} ->
            check_writable(Dir);
        {ok, #file_info{}} ->
            {error, not_a_directory};
        {error, enoent} ->
            {error, does_not_exist};
        {error, Reason} ->
            {error, Reason}
    end.

%% The access field doesn't reflect the search bit or ACLs, so the only
%% reliable check is to actually create a file.
%% The directory may be writable by others, so the probe name is random and the
%% file is created exclusively, so that a planted symlink isn't followed.
check_writable(Dir) ->
    Rand = binary_to_list(binary:encode_hex(crypto:strong_rand_bytes(8))),
    Probe = filename:join(Dir, ".crash_dump_probe." ++
                              node_file_name(node()) ++ "." ++ Rand),
    case file:open(Probe, [write, exclusive, raw]) of
        {ok, F} ->
            _ = file:close(F),
            _ = file:delete(Probe),
            ok;
        {error, _} ->
            {error, not_writable}
    end.

effective_dir(undefined) ->
    {undefined, []};
effective_dir(Dir) ->
    case check_dir(Dir) of
        ok ->
            {Dir, []};
        {error, Reason} ->
            {undefined, [{dir, Reason}]}
    end.

apply_dir() ->
    Dir = get_dir(),
    Problems =
        %% Without ERL_CRASH_DUMP_BASE we don't know the default dump names
        case os:getenv("ERL_CRASH_DUMP_BASE") of
            false ->
                [unmanaged];
            Base ->
                {Effective, DirProblems} = effective_dir(Dir),
                DirProblems ++
                    [{vm, Suffix, Error} ||
                        {Node, Suffix} <- vms(),
                        {error, Error} <-
                            [set_dump_path(
                               Node, dump_path(Effective, Base, Suffix))]]
        end,
    Status = {Dir, Problems},
    case ets:lookup(?MODULE, status) of
        [{status, Status}] ->
            ok;
        _ ->
            Problems =:= [] orelse
                ?log_warning("Problems with erlang crash dump directory ~p: ~p",
                             [Dir, Problems]),
            ets:insert(?MODULE, {status, Status})
    end.

vms() ->
    [{ns_server:get_babysitter_node(), "babysitter"},
     {node(), "ns_server"},
     {ns_node_disco:couchdb_node(), "ns_couchdb"}].

dump_path(undefined, Base, Suffix) ->
    Base ++ "." ++ Suffix;
dump_path(Dir, Base, Suffix) ->
    filename:join(Dir, filename:basename(Base) ++ "." ++ Suffix).

%% Node names may contain characters that aren't allowed in file names on
%% some platforms (e.g. ':' in ipv6 addresses on windows)
node_file_name(Node) ->
    [case C of
         _ when C >= $a, C =< $z; C >= $A, C =< $Z; C >= $0, C =< $9;
                C =:= $.; C =:= $-; C =:= $_; C =:= $@ -> C;
         _ -> $_
     end || C <- atom_to_list(Node)].

set_dump_path(Node, Path) ->
    case rpc:call(Node, ?MODULE, set_local_dump_path, [Path],
                  ?RPC_TIMEOUT) of
        unchanged ->
            ok;
        {changed, Old} ->
            ?log_info("Erlang crash dump path on ~p changed from ~p to ~p",
                      [Node, Old, Path]);
        Error ->
            {error, Error}
    end.

%% Called via rpc on babysitter, ns_server and ns_couchdb nodes
set_local_dump_path(Path) ->
    case os:getenv("ERL_CRASH_DUMP") of
        Path ->
            unchanged;
        Old ->
            true = os:putenv("ERL_CRASH_DUMP", Path),
            {changed, Old}
    end.

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

dump_path_test() ->
    ?assertEqual("erl_crash.dump.1.2.ns_server",
                 dump_path(undefined, "erl_crash.dump.1.2", "ns_server")),
    ?assertEqual("/dumps/erl_crash.dump.1.2.babysitter",
                 dump_path("/dumps", "/data/erl_crash.dump.1.2",
                           "babysitter")).

check_dir_on_down_node_test() ->
    fake_ns_config:setup(),
    try
        ?assertEqual([{'down@nohost', unknown}],
                     check_dir_on_nodes(['down@nohost'], "/"))
    after
        fake_ns_config:teardown()
    end.

check_dir_test() ->
    Dir = test_dir(),
    File = filename:join(Dir, "file"),
    try
        ok = file:make_dir(Dir),
        ok = file:write_file(File, <<>>),
        ?assertEqual(ok, check_dir(Dir)),
        ?assertEqual({ok, ["file"]}, file:list_dir(Dir)),
        %% Root ignores the mode bits and windows ignores them on directories
        case misc:is_windows() orelse os:cmd("id -u") =:= "0\n" of
            true ->
                ok;
            false ->
                ok = file:change_mode(Dir, 8#600),
                ?assertEqual({error, not_writable}, check_dir(Dir)),
                ok = file:change_mode(Dir, 8#700)
        end,
        ?assertEqual({error, not_a_directory}, check_dir(File)),
        ?assertEqual({error, does_not_exist},
                     check_dir(filename:join(Dir, "missing")))
    after
        file:change_mode(Dir, 8#700),
        file:del_dir_r(Dir)
    end.

test_dir() ->
    {ok, Cwd} = file:get_cwd(),
    filename:join(Cwd, "crash_dump_mgr_test." ++ os:getpid()).
-endif.

%% @author Couchbase <info@couchbase.com>
%% @copyright 2011-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.
-module(ale_tests).

-compile(nowarn_export_all).
-compile(export_all).

-include("ale.hrl").

-include_lib("eunit/include/eunit.hrl").

prepare() ->
    application:start(ale),

    ok = ale:start_sink(stderr, ale_stderr_sink, []),
    ok = ale:start_sink(disk, ale_disk_sink, ["/tmp/test_log"]),

    ok = ale:add_sink(?ERROR_LOGGER, disk, info),
    ok = ale:add_sink(?ALE_LOGGER, stderr, info),

    ok = ale:start_logger(info),
    ok = ale:start_logger(test),

    ok = ale:add_sink(info, stderr),
    ok = ale:add_sink(info, disk),
    ok = ale:add_sink(test, stderr).

test() ->
    Fn = fun () -> io:format("test local~n") end,
    RemoteSusp = ale:delay(io:format("test remote~n")),

    ale:debug(info,    "test message: ~p", [RemoteSusp]),
    ale:info(info,     "test message: ~p", [Fn()]),
    ale:warn(info,     "test message: ~p", [Fn()]),
    ale:error(info,    "test message: ~p", [RemoteSusp]),
    ale:critical(info, "test message: ~p", [test]),

    ale:xcritical(info, user_data_goes_here,
                  "test message (with user data): ~p", [test]),

    Error = error,
    Info = info,
    GetError = fun () -> error end,
    GetInfo = fun () -> info end,
    ale:log(Info, Error, "dynamic message test: ~p", [test]),
    ale:log(info, Error, "dynamic but known logger: ~p", [test]),
    ale:log(info, GetError(), "dynamic message (fn level): ~p", [test]),
    ale:log(Info, GetError(), "dynamic message (fn level) 2: ~p", [test]),
    ale:log(GetInfo(), GetError(),
            "dynamic message (fn both level and logger: ~p)", [test]),

    ale:xinfo(info, user_data, "test message: ~p", [Fn()]),
    ale:xerror(info, user_data, "test message: ~p", [Fn()]),

    ale:xlog(GetInfo(), error, user_data, "test message: ~p", [test]),
    ale:xlog(info, GetError(), user_data, "test message: ~p", [test]),
    ale:xlog(GetInfo(), GetError(), user_data, "test message: ~p", [test]),

    {error, {badarg, _}} = ale:start_logger(bad_logger, slkdfjlksdj),
    {error, badarg} = ale:set_loglevel(info, lsdkjflsdkj),
    {error, badarg} = ale:set_sync_loglevel(info, lksjdflkjs),
    {error, badarg} = ale:set_sink_loglevel(info, disk, lsdkjflksjd),
    {error, badarg} = ale:add_sink(?ALE_LOGGER, disk, lskdjflksdj),

    ok.

test_perf_loop(0) ->
    ok;
test_perf_loop(Times) ->
    ale:debug(ns_info, "test message: ~p", [test]),
    test_perf_loop(Times - 1).

test_perf() ->
    {Time, _} = timer:tc(fun test_perf_loop/1, [1000000]),
    io:format("Time spent: ~ps~n", [Time div 1000000]).

test_ale_codegen() ->
    ok = ale:start_sink(stderr_dummy, ale_stderr_sink, []),
    ok = ale:start_logger(info),
    ok = ale:add_sink(info, stderr_dummy),

    ale:warn(info, "test msg: ~p", ["hello"], [{chars_limit, 1000}]),
    ale:xwarn(info, user_data, "test msg: ~p", ["hello"], [{chars_limit, 1000}]),
    ok.

test_ale_codegen_test() ->
    ?assertEqual(ok, test_ale_codegen()).

%% Compiling a logger is slow, so ale_codegen leaves a logger be that is loaded
%% as compiled from the same source already.
codegen_unchanged_logger_test() ->
    Logger = codegen_test_logger,
    Module = ale_codegen:logger_impl(Logger),
    %% with no sinks, the logger's loglevel makes no difference to it
    Sinks = [{test_sink, ale_utils:sink_id(test_sink), debug,
              ale_stderr_sink:meta()}],
    try
        Compiles =
            count_calls(
              {dynamic_compile, load_from_string, 1},
              fun () ->
                      [ok = ale_codegen:load_logger(Logger, LogLevel,
                                                    ?DEFAULT_FORMATTER, Sinks)
                       || LogLevel <- [info, info, debug]]
              end),
        ?assertEqual(2, Compiles)
    after
        code:purge(Module),
        code:delete(Module),
        code:purge(Module)
    end.

%% How many times Body calls MFA.
count_calls({M, _, _} = MFA, Body) ->
    {module, M} = code:ensure_loaded(M),
    Self = self(),
    %% a process can't receive the trace messages about itself
    Tracer = spawn_link(fun () -> count_calls_loop(Self, 0) end),
    1 = erlang:trace_pattern(MFA, true, [global]),
    1 = erlang:trace(Self, true, [call, {tracer, Tracer}]),
    try
        Body()
    after
        erlang:trace(Self, false, [call]),
        erlang:trace_pattern(MFA, false, [global])
    end,
    TraceRef = erlang:trace_delivered(Self),
    receive
        {trace_delivered, Self, TraceRef} ->
            ok
    end,
    Tracer ! {done, Self},
    receive
        {calls, Tracer, Count} ->
            Count
    end.

count_calls_loop(Parent, Count) ->
    receive
        {trace, Parent, call, _} ->
            count_calls_loop(Parent, Count + 1);
        {done, Parent} ->
            Parent ! {calls, self(), Count}
    end.

%% ale_sup is one_for_all, so a crash of any of its children restarts ale.
%% ale used to be unable to survive that: init/1 removes the
%% ?ERROR_LOGGER/?TRACE_LOGGER handlers left behind by the previous
%% incarnation, which makes logger cast {removing_handler, _} back to ale, and
%% handling that cast after init/1 had already reinstalled the handlers killed
%% it with {error, {already_exist, _}}. ale_sup then exceeded its restart
%% intensity within milliseconds and took the whole ale application down.
%%
%% Runs on a peer node. It can't use the ale of the node running the tests:
%% under the ns_server suite that is the one t.erl:fake_loggers/0 sets up, and
%% restarting ale_sup takes its sinks down with it, leaving every logger
%% compiled against them failing with noproc for the rest of the run.
restart_test_() ->
    {setup, fun start_ale_peer/0, fun stop_ale_peer/1,
     fun (Peer) ->
             {"ale survives a restart",
              fun () ->
                      %% under eunit's default 5s per-test timeout, so that a
                      %% hung peer is reported as a failure
                      on_peer(Peer, assert_survives_restart, [], 4000)
              end}
     end}.

assert_survives_restart() ->
    OldPid = whereis(ale),
    exit(OldPid, kill),
    ?assert(wait_until(fun () -> is_pid(whereis(ale)) andalso
                                     whereis(ale) =/= OldPid end, 20)),

    %% The crash this guards against hits the new ale only once it gets round
    %% to the {removing_handler, _} casts, so give it time before checking
    %% that it is still the same process.
    NewPid = whereis(ale),
    timer:sleep(500),
    ?assertEqual(NewPid, whereis(ale)),
    assert_handlers_intact().

%% logger removes a handler whenever that handler's log/2 raises, from
%% whatever process happened to be logging, and anybody can call
%% logger:remove_handler/1. ale has to put the handler back, and do it only
%% by adding it: removing one of ours itself could race with logger removing
%% the other one, and logger's removals of different handlers aren't safe
%% against each other.
removed_handler_test_() ->
    {foreach, fun start_ale/0, fun stop_ale/1,
     [{"a removed " ++ atom_to_list(Logger) ++ " is put back",
       fun () -> assert_reinstalled(Logger) end}
      || Logger <- [?ERROR_LOGGER, ?TRACE_LOGGER]]}.

assert_reinstalled(Logger) ->
    Ale = whereis(ale),
    Watch = watch_handler_changes(),
    ok = logger:remove_handler(Logger),
    %% rather than wait for ale's next periodic check
    Ale ! periodic_check_logger_handlers,
    Reinstalled = wait_until(fun () -> handler_is_ale(Logger) end, 20),
    %% give ale time to do anything more it might do about it
    timer:sleep(300),
    Changes = handler_changes(Watch),

    ?assert(Reinstalled),
    ?assertEqual(Ale, whereis(ale)),
    ?assertEqual([{remove_handler, Logger}, {add_handler, Logger}], Changes),
    assert_handlers_intact().

%% ale's log/2 must not raise: logger would remove the handler, and when a
%% sink is down (say, while ale_sup restarts) that is lots of processes
%% removing both of our handlers at once, which can leave one of them
%% installed but never called.
%%
%% The sink is taken down by unregistering the name the loggers call it by,
%% which fails those calls with noproc just like a sink that is gone. Runs on
%% a peer node, since other tests log through the sinks of the node running
%% the tests.
sink_outage_test_() ->
    {setup, fun start_ale_peer/0, fun stop_ale_peer/1,
     fun (Peer) ->
             {"a handler that fails to log is not removed",
              fun () ->
                      on_peer(Peer, assert_log_failure_kept, [], 4000)
              end}
     end}.

assert_log_failure_kept() ->
    %% keep the events logged here off the console of the peer, which is the
    %% output of the tests
    ok = logger:remove_handler(default),
    ok = ale:start_sink(test_sink, ale_stderr_sink, []),
    ok = ale:add_sink(?ERROR_LOGGER, test_sink),
    ok = ale:add_sink(?TRACE_LOGGER, test_sink),
    ok = ale:set_loglevel(?TRACE_LOGGER, debug),
    SinkId = ale_utils:sink_id(test_sink),
    Sink = whereis(SinkId),

    Watch = watch_handler_changes(),
    true = unregister(SinkId),
    try
        logger:error("logged while the sink is down"),
        %% the kind of event ?TRACE_LOGGER is there for
        logger:notice(#{label => {supervisor, progress},
                        report => [{supervisor,
                                    {self(), tls_dyn_connection_sup}},
                                   {started, [{pid, self()}]}]})
    after
        true = register(SinkId, Sink)
    end,
    ?assertEqual([], handler_changes(Watch)),
    assert_handlers_intact().

%% ale makes calls to its sinks from its own process. A sink that is down, or
%% dies before it replies, must not take ale down with it: ale_sup is
%% one_for_all, so every other sink would go too, and nothing starts them
%% again. Each test runs on a peer node of its own, since a failure restarts
%% ale_sup.
sink_failure_test_() ->
    Tests = [{"get_all_used_deks with a failed sink",
              assert_used_deks_sink_failure},
             {"restart_sink of a failed sink", assert_restart_failed_sink},
             {"set_log_deks_snapshot with a failed sink",
              assert_set_deks_sink_failure},
             {"drop_log_deks with a failed sink",
              assert_drop_deks_sink_failure},
             {"sync_sink raises if the sink dies during it",
              assert_sync_sink_failure}],
    {foreach, fun start_ale_peer/0, fun stop_ale_peer/1,
     [fun (Peer) ->
              {Title, fun () -> on_peer(Peer, Fun, [], 4000) end}
      end || {Title, Fun} <- Tests]}.

assert_used_deks_sink_failure() ->
    Ale = start_test_sinks(),
    %% bad dies while ale waits on it
    ?assertMatch({error, [{bad, {error, {sink_failed, died_on_call}}}]},
                 ale:get_all_used_deks()),
    %% and is then down until ale_dynamic_sup restarts it
    ?assertMatch({error, [{bad, {error, unknown_sink}}]},
                 ale:get_all_used_deks()),
    assert_ale_intact(Ale).

%% bad dies when asked, before it is stopped, which DEKs its files use
assert_restart_failed_sink() ->
    Ale = start_test_sinks(),
    ?assertEqual(ok, ale:restart_sink(bad, ale_test_sink,
                                      [{in_use, [bad_dek]}])),
    assert_ale_intact(Ale),
    ?assertEqual([bad, good], sink_names()),
    ?assertEqual({ok, [bad_dek, good_dek]}, ale:get_all_used_deks()).

assert_set_deks_sink_failure() ->
    Ale = start_test_sinks(),
    ?assertMatch({error, [{bad, {error, {sink_failed, died_on_call}}}]},
                 ale:set_log_deks_snapshot(#{})),
    assert_ale_intact(Ale).

assert_drop_deks_sink_failure() ->
    Ale = start_test_sinks(),
    ?assertMatch({error, [{bad, {error, {sink_failed, died_on_call}}}]},
                 ale:drop_log_deks([good_dek], 1024, 2000)),
    %% the drop runs in a process linked to ale
    timer:sleep(100),
    assert_ale_intact(Ale).

%% Unlike the calls ale makes to its sinks itself, sync_sink/1 runs in the
%% process that wants the sink synced, and leaves a sink dying during it for
%% that process to deal with.
assert_sync_sink_failure() ->
    Ale = start_test_sinks(),
    ?assertExit({died_on_call, _}, ale:sync_sink(bad)),
    %% and is then down until ale_dynamic_sup restarts it
    ?assertEqual({error, unknown_sink}, ale:sync_sink(bad)),
    assert_ale_intact(Ale).

%% Starts sinks good, which says its files use good_dek, and bad, which dies
%% whenever it is called. Returns ale's pid.
start_test_sinks() ->
    %% keep the reports of bad dying off the console of the peer, which is the
    %% output of the tests
    ok = logger:remove_handler(default),
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    ok = ale:start_sink(bad, ale_test_sink, [die]),
    whereis(ale).

%% ale hasn't restarted, so still knows about good, which is still running.
assert_ale_intact(Ale) ->
    ?assertEqual(Ale, whereis(ale)),
    ?assert(lists:member(good, sink_names())),
    ?assert(is_pid(whereis(ale_utils:sink_id(good)))),
    ok.

sink_names() ->
    lists:sort([Name || {Name, _Meta} <-
                            proplists:get_value(
                              sinks, ale:capture_logging_diagnostics())]).

%% restart_sink/3 stops a sink and starts it again in one call, so that ale
%% never sees it stopped. Each test runs on a peer node of its own, since a
%% failure restarts ale_sup.
restart_sink_test_() ->
    Tests = [{"a restarted sink is still logged to",
              assert_restarted_sink_logged_to},
             {"a sink that fails to start again is still reported on",
              assert_failed_restart_reported},
             {"a sink that fails to start again, with its DEKs unknown, "
              "blocks every drop", assert_failed_restart_unknown_deks},
             {"a sink restarted with other meta is logged to as it says",
              assert_restarted_sink_meta_used}],
    {foreach, fun start_ale_peer/0, fun stop_ale_peer/1,
     [fun (Peer) ->
              {Title, fun () -> on_peer(Peer, Fun, [], 4000) end}
      end || {Title, Fun} <- Tests]}.

assert_restarted_sink_logged_to() ->
    Ale = whereis(ale),
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, good),
    SinkId = ale_utils:sink_id(good),
    Pid = whereis(SinkId),
    ?assertEqual(ok, ale:restart_sink(good, ale_test_sink,
                                      [{in_use, [new_dek]}])),
    ?assertNotEqual(Pid, whereis(SinkId)),
    ?assertEqual({ok, [new_dek]}, ale:get_all_used_deks()),
    ?assertEqual([good], logger_sink_names(test_logger)),
    %% calls every sink test_logger is compiled to log to
    ?assertEqual(ok, ale:sync(test_logger)),
    %% compiles test_logger again
    ?assertEqual(ok, ale:set_loglevel(test_logger, debug)),
    assert_ale_intact(Ale).

%% Its files may still use the DEKs they used when it was stopped.
assert_failed_restart_reported() ->
    %% keep the reports of good failing to start off the console of the peer,
    %% which is the output of the tests
    ok = logger:remove_handler(default),
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    New = [{fail_start_if, good_fails, {in_use, [new_dek]}}],
    persistent_term:put(good_fails, true),
    ?assertMatch({error, _}, ale:restart_sink(good, ale_test_sink, New)),
    ?assertEqual([], sink_names()),
    ?assertEqual({ok, [good_dek]}, ale:get_all_used_deks()),
    %% but nothing can re-encrypt them
    ?assertEqual({error, [{good, {error, not_running}}]},
                 ale:drop_log_deks([good_dek], 1024, 2000)),
    ?assertEqual({error, [{good, {error, not_running}}]},
                 ale:drop_log_deks([other_dek, good_dek], 1024, 2000)),
    %% nor need they be, for DEKs that they didn't use
    ?assertEqual(ok, ale:drop_log_deks([other_dek], 1024, 2000)),

    persistent_term:put(good_fails, false),
    ?assertEqual(ok, ale:restart_sink(good, ale_test_sink, New)),
    ?assertEqual({ok, [new_dek]}, ale:get_all_used_deks()),
    ?assertEqual(ok, ale:drop_log_deks([good_dek], 1024, 2000)),
    ok.

%% bad dies when asked, before it is stopped, which DEKs its files use, and
%% then fails to start again. Its files may then use any DEKs, so dropping any
%% fails, as nothing can re-encrypt them.
assert_failed_restart_unknown_deks() ->
    %% keep the reports of bad dying and failing to start off the console of
    %% the peer, which is the output of the tests
    ok = logger:remove_handler(default),
    Bad = [{fail_start_if, bad_fails, die}],
    ok = ale:start_sink(bad, ale_test_sink, Bad),
    persistent_term:put(bad_fails, true),
    ?assertMatch({error, _}, ale:restart_sink(bad, ale_test_sink, Bad)),
    ?assertEqual([], sink_names()),
    ?assertMatch({error, [{bad, {error, {sink_failed, died_on_call}}}]},
                 ale:get_all_used_deks()),
    ?assertEqual({error, [{bad, {error, not_running}}]},
                 ale:drop_log_deks([other_dek], 1024, 2000)),
    ok.

%% The loggers that log to a sink are compiled with its meta, which decides,
%% for one, whether they cast to it or call it. So a sink restarted with a
%% module whose meta differs has them compiled again.
assert_restarted_sink_meta_used() ->
    Ale = whereis(ale),
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, good),
    ?assertEqual(ok, ale:restart_sink(good, ale_test_sync_sink,
                                      [{in_use, [good_dek]}])),
    ?assertEqual(ok, ale:error(test_logger, "logged after the restart")),
    %% so that a cast, were the logger still compiled to cast, has arrived
    ?assertEqual(ok, ale:sync(test_logger)),
    ?assertEqual({1, 0}, {sink_count(good, logs), sink_count(good, cast_logs)}),
    assert_ale_intact(Ale).

%% How many times sink Name has counted Key; see ale_test_sync_sink.
sink_count(Name, Key) ->
    {dictionary, Dict} =
        process_info(whereis(ale_utils:sink_id(Name)), dictionary),
    proplists:get_value(Key, Dict, 0).

logger_sink_names(Logger) ->
    Loggers = proplists:get_value(loggers, ale:capture_logging_diagnostics()),
    Sinks = proplists:get_value(sinks, proplists:get_value(Logger, Loggers)),
    lists:sort([Name || {Name, _LogLevel} <- Sinks]).

%% The sinks that Logger is compiled to log to, as those that syncing it syncs,
%% whereas logger_sink_names/1 gives those that it should log to.
synced_sink_names(Logger) ->
    Before = sync_counts(),
    ok = ale:sync(Logger),
    lists:sort([Name || {Name, Syncs} <- sync_counts(),
                        Syncs > proplists:get_value(Name, Before, 0)]).

sync_counts() ->
    [{Name, proplists:get_value(syncs, Dict, 0)} ||
        Name <- sink_names(),
        {dictionary, Dict} <-
            [process_info(whereis(ale_utils:sink_id(Name)), dictionary)]].

%% ale_sup is one_for_all, so when any of its children dies, ale and every
%% sink are started afresh. ale has to start again the sinks and loggers it
%% had: nothing else would, so nothing would be logged any more, and
%% get_all_used_deks/0 would say that no DEKs are in use by files that still
%% use them. Each test runs on a peer node of its own, since it restarts
%% ale_sup.
restore_test_() ->
    Tests = [{"sinks and loggers are restored after a restart",
              assert_config_restored},
             {"a sink that fails to start again is retried",
              assert_failed_restore_retried},
             {"a retry compiles each logger of the sinks it starts once",
              assert_retry_compiles_loggers_once},
             {"a restart in which every sink starts again compiles no logger",
              assert_restore_compiles_nothing},
             {"an event logged right after a restart reaches error_logger's "
              "sinks", assert_event_logged_after_restart},
             {"a sink that start_sink fails to start is not wanted",
              assert_failed_start_not_wanted},
             {"a sink that restart_sink fails to start is not wanted",
              assert_failed_restart_not_wanted},
             {"a sink that restart_sink stops, and fails to start, is "
              "tried again as it was", assert_stopped_sink_retried},
             {"loggers are restored after ale dies while restoring them",
              assert_restored_after_failed_init},
             {"a failed sink that is restarted is logged to again",
              assert_failed_sink_restarted}],
    {foreach, fun start_ale_peer/0, fun stop_ale_peer/1,
     [fun (Peer) ->
              {Title, fun () -> on_peer(Peer, Fun, [], 4000) end}
      end || {Title, Fun} <- Tests]}.

assert_config_restored() ->
    Dir = make_temp_dir(),
    try
        Log = filename:join(Dir, "test.log"),
        ok = ale:start_sink(disk, ale_disk_sink, [Log, []]),
        ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
        ok = ale:start_logger(test_logger, info),
        ok = ale:add_sink(test_logger, disk),
        ok = ale:add_sink(test_logger, good, warn),
        %% a default logger, which init/1 starts itself on the first start
        ok = ale:add_sink(?ERROR_LOGGER, good),
        ok = ale:set_loglevel(?ERROR_LOGGER, warn),
        Before = sorted_diagnostics(),

        restart_ale(),

        ?assertEqual(Before, sorted_diagnostics()),
        ?assertEqual({ok, [good_dek]}, ale:get_all_used_deks()),
        ale:info(test_logger, "logged after the restart"),
        ok = ale:sync_sink(disk),
        {ok, Contents} = file:read_file(Log),
        ?assertNotEqual(nomatch,
                        binary:match(Contents, <<"logged after the restart">>)),
        ok
    after
        file:del_dir_r(Dir)
    end.

assert_failed_restore_retried() ->
    %% keep the reports of flaky failing to start off the console of the peer,
    %% which is the output of the tests
    ok = logger:remove_handler(default),
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    ok = ale:start_sink(flaky, ale_test_sink,
                        [{fail_start_if, flaky_fails, {in_use, [flaky_dek]}}]),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, good),
    ok = ale:add_sink(test_logger, flaky),
    persistent_term:put(flaky_fails, true),

    restart_ale(),

    Ale = whereis(ale),
    ?assertEqual([good], sink_names()),
    %% flaky's files may use DEKs that nothing else knows about
    ?assertEqual({error, [{flaky, {error, not_running}}]},
                 ale:get_all_used_deks()),
    ?assertEqual({error, [{flaky, {error, not_running}}]},
                 ale:drop_log_deks([good_dek], 1024, 2000)),
    ?assertEqual([flaky, good], logger_sink_names(test_logger)),
    ?assertEqual([good], synced_sink_names(test_logger)),
    %% compiles test_logger again, as any call might
    ?assertEqual(ok, ale:set_loglevel(test_logger, debug)),
    ?assertEqual([good], synced_sink_names(test_logger)),
    ?assertEqual(Ale, whereis(ale)),

    persistent_term:put(flaky_fails, false),
    %% rather than wait for ale's next try
    Ale ! retry_sink_starts,
    ?assertEqual({ok, [flaky_dek, good_dek]}, ale:get_all_used_deks()),
    ?assertEqual([flaky, good], sink_names()),
    ?assertEqual([flaky, good], synced_sink_names(test_logger)),
    ?assertEqual(Ale, whereis(ale)),
    ok.

%% ale can't answer anybody while it compiles a logger, which can take a good
%% part of a second. So when a retry starts several sinks that a logger lists,
%% it compiles the logger once they are all running, rather than as each of
%% them starts; and it leaves alone the loggers that list none of them.
assert_retry_compiles_loggers_once() ->
    ok = logger:remove_handler(default),
    Flaky = fun (Dek) -> [{fail_start_if, flaky_fails, {in_use, [Dek]}}] end,
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    ok = ale:start_sink(flaky1, ale_test_sink, Flaky(flaky1_dek)),
    ok = ale:start_sink(flaky2, ale_test_sink, Flaky(flaky2_dek)),
    ok = ale:start_logger(test_logger),
    [ok = ale:add_sink(test_logger, Sink) || Sink <- [good, flaky1, flaky2]],
    ok = ale:start_logger(other_logger),
    ok = ale:add_sink(other_logger, good),
    persistent_term:put(flaky_fails, true),

    restart_ale(),

    ?assertEqual([good], sink_names()),
    persistent_term:put(flaky_fails, false),
    ?assertEqual([test_logger],
                 loggers_compiled(fun () ->
                                          whereis(ale) ! retry_sink_starts
                                  end)),
    ?assertEqual([flaky1, flaky2, good], sink_names()),
    ?assertEqual([flaky1, flaky2, good], synced_sink_names(test_logger)),
    ?assertEqual([good], synced_sink_names(other_logger)),
    ok.

%% Runs Fun, and returns, sorted, the name of each logger that ale compiles
%% until it has done what Fun asked of it, as many times as it compiles it.
loggers_compiled(Fun) ->
    Ale = whereis(ale),
    MFA = {ale_codegen, load_logger, 4},
    1 = erlang:trace_pattern(MFA, true, [global]),
    1 = erlang:trace(Ale, true, [call, {tracer, self()}]),
    try
        Fun(),
        _ = sys:get_state(Ale),
        Ref = erlang:trace_delivered(Ale),
        receive {trace_delivered, Ale, Ref} -> ok end,
        lists:sort(collect_loggers_compiled())
    after
        erlang:trace(Ale, false, [call]),
        erlang:trace_pattern(MFA, false, [global])
    end.

collect_loggers_compiled() ->
    receive
        {trace, _Pid, call, {ale_codegen, load_logger, [Name | _]}} ->
            [Name | collect_loggers_compiled()]
    after 0 ->
            []
    end.

%% After a restart in which every sink starts again, every logger, the default
%% ones included, is loaded already as init/1 would compile it, so none is
%% compiled: ale can't answer anybody while it compiles one. In particular,
%% the default loggers aren't started afresh with no sinks, only to be
%% compiled again with theirs.
assert_restore_compiles_nothing() ->
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, good),
    ok = ale:add_sink(?ERROR_LOGGER, good),
    ok = ale:add_sink(?ALE_LOGGER, good),
    Before = sorted_diagnostics(),

    ?assertEqual([], restart_ale_compiling()),

    ?assertEqual(Before, sorted_diagnostics()),
    [?assertEqual([good], synced_sink_names(Logger))
     || Logger <- [test_logger, ?ERROR_LOGGER, ?ALE_LOGGER]],
    ?assertEqual([], synced_sink_names(?TRACE_LOGGER)),
    ok.

%% Restarts ale, and returns, sorted, the module of each logger that the new
%% ale compiles, as many times as it compiles it, leaving out those that it
%% leaves be as loaded already (see ale_codegen:load_logger/4).
restart_ale_compiling() ->
    MFA = {dynamic_compile, load_from_string, 1},
    {module, _} = code:ensure_loaded(dynamic_compile),
    1 = erlang:trace_pattern(MFA, true, [global]),
    %% the new ale, which ale_sup starts
    _ = erlang:trace(new_processes, true, [call, {tracer, self()}]),
    try
        restart_ale(),
        Ref = erlang:trace_delivered(all),
        receive {trace_delivered, all, Ref} -> ok end,
        lists:sort(collect_modules_compiled())
    after
        erlang:trace(new_processes, false, [call]),
        erlang:trace(all, false, [call]),
        erlang:trace_pattern(MFA, false, [global])
    end.

collect_modules_compiled() ->
    receive
        {trace, _Pid, call, {dynamic_compile, load_from_string, [Source]}} ->
            {match, [Module]} =
                re:run(Source, "^-module\\('([^']+)'\\)\\.",
                       [{capture, all_but_first, list}]),
            [list_to_atom(Module) | collect_modules_compiled()]
    after 0 ->
            []
    end.

%% init/1 removes ale's logger handlers, as the ale before the restart left
%% them, and adds them back once it has put back the loggers they log to. So
%% an event logged right after a restart reaches the sinks of ?ERROR_LOGGER.
assert_event_logged_after_restart() ->
    ok = logger:remove_handler(default),
    ok = ale:start_sink(reports, ale_test_sync_sink, [{in_use, [reports_dek]}]),
    ok = ale:add_sink(?ERROR_LOGGER, reports),

    restart_ale(),

    Before = sink_count(reports, logs),
    logger:error("logged right after the restart"),
    %% the sink is called, not cast to, so it has counted it by now
    ?assert(sink_count(reports, logs) > Before),
    ok.

%% start_sink/3 and restart_sink/3 leave it to their caller to try again. If
%% ale did too, and got there first, a caller of start_sink/3 would fail with
%% duplicate_sink from then on.
assert_failed_start_not_wanted() ->
    assert_failed_start_not_wanted(start_sink).

assert_failed_restart_not_wanted() ->
    assert_failed_start_not_wanted(restart_sink).

assert_failed_start_not_wanted(Start) ->
    ok = logger:remove_handler(default),
    ok = ale:start_sink(good, ale_test_sink, [{in_use, [good_dek]}]),
    Late = [{fail_start_if, late_fails, {in_use, [late_dek]}}],
    persistent_term:put(late_fails, true),
    ?assertMatch({error, _}, ale:Start(late, ale_test_sink, Late)),
    ?assertEqual({ok, [good_dek]}, ale:get_all_used_deks()),
    ?assertEqual(ok, ale:drop_log_deks([good_dek], 1024, 2000)),

    persistent_term:put(late_fails, false),
    whereis(ale) ! retry_sink_starts,
    ?assertEqual([good], sink_names()),
    restart_ale(),
    ?assertEqual([good], sink_names()),

    ?assertEqual(ok, ale:Start(late, ale_test_sink, Late)),
    ?assertEqual({ok, [good_dek, late_dek]}, ale:get_all_used_deks()),
    %% and now that it has started, it is started again after a restart
    restart_ale(),
    ?assertEqual([good, late], sink_names()),
    ok.

%% A sink that was running until restart_sink/3 stopped it is still wanted as
%% it was, with the args it was running with, not those it failed to start
%% with. The loggers that list it go on listing it, and leave it out until it
%% is running again, rather than crash ale when they are compiled.
assert_stopped_sink_retried() ->
    ok = logger:remove_handler(default),
    Old = [{fail_start_if, good_fails, {in_use, [old_dek]}}],
    New = [{fail_start_if, good_fails, {in_use, [new_dek]}}],
    ok = ale:start_sink(good, ale_test_sink, Old),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, good),
    Ale = whereis(ale),
    persistent_term:put(good_fails, true),
    ?assertMatch({error, _}, ale:restart_sink(good, ale_test_sink, New)),
    %% compiles test_logger again
    ?assertEqual(ok, ale:set_loglevel(test_logger, debug)),
    ?assertEqual([good], logger_sink_names(test_logger)),
    ?assertEqual([], synced_sink_names(test_logger)),
    ?assertEqual(Ale, whereis(ale)),
    %% what its files used when it was stopped
    ?assertEqual({ok, [old_dek]}, ale:get_all_used_deks()),

    %% and after a restart, that is lost, but it is still wanted as it was
    restart_ale(),
    ?assertEqual([], sink_names()),
    ?assertEqual([good], logger_sink_names(test_logger)),
    ?assertEqual({error, [{good, {error, not_running}}]},
                 ale:get_all_used_deks()),

    persistent_term:put(good_fails, false),
    %% rather than wait for ale's next try
    whereis(ale) ! retry_sink_starts,
    ?assertEqual([good], sink_names()),
    ?assertEqual({ok, [old_dek]}, ale:get_all_used_deks()),
    ?assertEqual([good], synced_sink_names(test_logger)),

    %% the caller trying again is fine, now that ale has
    ?assertEqual(ok, ale:restart_sink(good, ale_test_sink, New)),
    ?assertEqual({ok, [new_dek]}, ale:get_all_used_deks()),
    ?assertEqual([good], synced_sink_names(test_logger)),
    ok.

%% Should ale die while it puts back the sinks and loggers, as here, where the
%% sink kills it while it is being started again, the next init/1 must still
%% find each logger as it was: the init/1 that died mustn't have saved
%% ?ERROR_LOGGER, or any other logger, over the one in the table with no sinks.
assert_restored_after_failed_init() ->
    ok = logger:remove_handler(default),
    ok = ale:start_sink(killer, ale_test_sink,
                        [{kill_ale_if, kill_ale, {in_use, [killer_dek]}}]),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, killer),
    ok = ale:add_sink(?ERROR_LOGGER, killer),
    Before = sorted_diagnostics(),
    persistent_term:put(kill_ale, true),

    exit(whereis(ale), kill),
    %% the ale that ale_sup starts next is killed in init/1, and the one after
    %% that isn't
    ?assert(wait_until(fun () -> not persistent_term:get(kill_ale) end, 20)),
    ?assert(wait_until(fun () ->
                               try sys:get_state(ale) of
                                   _ ->
                                       true
                               catch
                                   exit:_ ->
                                       false
                               end
                       end, 20)),

    ?assertEqual(Before, sorted_diagnostics()),
    ?assertEqual([killer], synced_sink_names(?ERROR_LOGGER)),
    ?assertEqual([killer], synced_sink_names(test_logger)),
    ok.

%% Unlike a sink that is running, one that failed to start is left out of the
%% loggers that log to it, which have to be compiled again once it is running.
assert_failed_sink_restarted() ->
    ok = logger:remove_handler(default),
    ok = ale:start_sink(flaky, ale_test_sink,
                        [{fail_start_if, flaky_fails, {in_use, [flaky_dek]}}]),
    ok = ale:start_logger(test_logger),
    ok = ale:add_sink(test_logger, flaky),
    persistent_term:put(flaky_fails, true),

    restart_ale(),

    ?assertEqual([], synced_sink_names(test_logger)),
    persistent_term:put(flaky_fails, false),
    ?assertEqual(ok, ale:restart_sink(flaky, ale_test_sink,
                                      [{in_use, [flaky_dek]}])),
    ?assertEqual([flaky], synced_sink_names(test_logger)),
    ?assertEqual({ok, [flaky_dek]}, ale:get_all_used_deks()),
    ok.

%% Kills ale, which makes ale_sup restart all of its children, and waits for
%% the new ale to start.
restart_ale() ->
    OldPid = whereis(ale),
    exit(OldPid, kill),
    ?assert(wait_until(fun () -> is_pid(whereis(ale)) andalso
                                     whereis(ale) =/= OldPid end, 20)),
    %% returns once the new ale's init/1 has
    _ = sys:get_state(ale),
    ok.

%% ale:capture_logging_diagnostics/0, in an order that doesn't depend on that
%% of ale's dicts.
sorted_diagnostics() ->
    [{sinks, Sinks}, {loggers, Loggers}] = ale:capture_logging_diagnostics(),
    [{sinks, lists:sort(Sinks)},
     {loggers,
      lists:sort([{Name, lists:keyreplace(sinks, 1, Props,
                                          {sinks, lists:sort(LoggerSinks)})}
                  || {Name, Props} <- Loggers,
                     {sinks, LoggerSinks} <- [lists:keyfind(sinks, 1,
                                                            Props)]])}].

make_temp_dir() ->
    Dir = filename:join(os:getenv("TMPDIR", "/tmp"),
                        "ale_tests_" ++ os:getpid() ++ "_" ++
                            integer_to_list(erlang:unique_integer([positive]))),
    ok = filelib:ensure_path(Dir),
    Dir.

%% Runs ?MODULE:Fun(Args...) on Peer, failing the test unless it returns ok.
on_peer(Peer, Fun, Args, Timeout) ->
    ?assertEqual(ok, peer:call(Peer, ?MODULE, Fun, Args, Timeout)).

start_ale_peer() ->
    %% standard_io rather than distribution: works whether or not the node
    %% running the tests is distributed, and needs no node name
    {ok, Peer, _Node} = peer:start_link(#{connection => standard_io,
                                          wait_boot => 30000}),
    true = peer:call(Peer, code, set_path, [code:get_path()]),
    {ok, _} = peer:call(Peer, application, ensure_all_started, [ale]),
    Peer.

stop_ale_peer(Peer) ->
    peer:stop(Peer).

start_ale() ->
    {ok, Started} = application:ensure_all_started(ale),
    Started.

stop_ale([]) ->
    %% ale was already running when we got here -- the test harness
    %% (t.erl:fake_loggers/0) starts it, with sinks the rest of the suite logs
    %% through. Not ours to tear down.
    ok;
stop_ale(Started) ->
    lists:foreach(fun application:stop/1, lists:reverse(Started)),
    _ = logger:remove_handler(?ERROR_LOGGER),
    _ = logger:remove_handler(?TRACE_LOGGER),
    ok.

%% Both of our handlers are installed, and each is listed once: logger calls a
%% handler once for every time it is listed.
assert_handlers_intact() ->
    lists:foreach(
      fun (Logger) ->
              ?assert(handler_is_ale(Logger)),
              ?assertEqual({Logger, 1}, {Logger, times_listed(Logger)})
      end, [?ERROR_LOGGER, ?TRACE_LOGGER]),
    ok.

times_listed(Logger) ->
    length([Id || Id <- logger:get_handler_ids(), Id =:= Logger]).

handler_is_ale(Logger) ->
    lists:member(Logger, logger:get_handler_ids()) andalso
        case logger:get_handler_config(Logger) of
            {ok, #{module := ale}} ->
                true;
            _ ->
                false
        end.

%% Starts collecting the requests logger_server gets to add or remove one of
%% our handlers, whoever they come from. handler_changes/1 stops it and
%% returns them.
watch_handler_changes() ->
    Self = self(),
    Ref = make_ref(),
    Watch = fun (FuncState, {in, {'$gen_call', _, Request}}, _)
                  when element(1, Request) =:= add_handler;
                       element(1, Request) =:= remove_handler ->
                    case lists:member(element(2, Request),
                                      [?ERROR_LOGGER, ?TRACE_LOGGER]) of
                        true ->
                            Self ! {Ref, {element(1, Request),
                                          element(2, Request)}};
                        false ->
                            ok
                    end,
                    FuncState;
                (FuncState, _Event, _) ->
                    FuncState
            end,
    ok = sys:install(logger, {Watch, ok}),
    {Ref, Watch}.

handler_changes({Ref, Watch}) ->
    ok = sys:remove(logger, Watch),
    collect_handler_changes(Ref, []).

collect_handler_changes(Ref, Acc) ->
    receive
        {Ref, Change} ->
            collect_handler_changes(Ref, [Change | Acc])
    after
        0 ->
            lists:reverse(Acc)
    end.

wait_until(_Pred, 0) ->
    false;
wait_until(Pred, TriesLeft) ->
    case Pred() of
        true ->
            true;
        false ->
            timer:sleep(100),
            wait_until(Pred, TriesLeft - 1)
    end.

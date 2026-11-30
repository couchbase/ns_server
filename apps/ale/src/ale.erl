%% @author Couchbase <info@couchbase.com>
%% @copyright 2011-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.

-module(ale).

-behaviour(gen_server).

-export([start_link/0,
         create_config_table/0,
         start_sink/3, restart_sink/3,
         start_logger/1, start_logger/2, start_logger/3,
         stop_logger/1,
         add_sink/2, add_sink/3,
         set_loglevel/2, get_loglevel/1,
         set_sink_loglevel/3, get_sink_loglevel/2,
         sync_sink/1,
         sync_all_sinks/0,
         init_log_encryption_ds/1,
         get_sink_ds/1,
         set_global_log_deks_snapshot/1,
         get_global_log_deks_snapshot/0,
         set_log_deks_snapshot/1,
         get_all_used_deks/0,
         drop_log_deks/3,

         %% Callbacks for encryption
         create_no_deks_snapshot/0,
         file_encrypt_state_match/2,
         validate_encr_file_with_ds/2,
         is_file_encrypted/1,
         file_encrypt_init/1,
         file_encrypt_finish/1,
         file_encrypt_cont/3,
         file_encrypt_chunk/2,
         reencrypt_file/4,
         get_in_use_deks/1,

         with_configuration_batching/1,

         capture_logging_diagnostics/0,

         %% counterparts of pseudo-functions handled by ale_transform
         get_effective_loglevel/1, is_loglevel_enabled/2, sync/1,

         debug/2, debug/3, debug/4, xdebug/5, xdebug/6,
         info/2, info/3, info/4, xinfo/5, xinfo/6,
         warn/2, warn/3, warn/4, xwarn/5, xwarn/6,
         error/2, error/3, error/4, xerror/5, xerror/6,
         critical/2, critical/3, critical/4, xcritical/5, xcritical/6]).

%% logger callbacks.
-export([adding_handler/1, removing_handler/1, log/2]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-include("ale.hrl").

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").
-endif.

%% How often we check that our logger handlers are still there; see
%% handle_info/2.
-define(HANDLER_PERIODIC_CHECK_INTERVAL, 10000).

%% The sinks and loggers we have been asked for; see create_config_table/0.
-define(CONFIG_TABLE, ale_config).

%% How often we try again to start the sinks that were running, and then failed
%% to start again, after ale_sup restarted us or from restart_sink/3; see
%% get_failed_sinks/1.
-define(SINK_START_RETRY_INTERVAL, 60000).

%% sinks holds the sinks that are running; ?CONFIG_TABLE also has those of
%% get_failed_sinks/1.
-record(state, {compile_frozen = false :: boolean(),
                sinks                  :: dict:dict(),
                loggers                :: dict:dict(),
                historical_deks        :: dict:dict(),
                drop_deks_ref          :: undefined | {pid(), reference()},
                periodic_handler_check_timer = undefined
                    :: undefined | reference(),
                sink_start_retry_timer = undefined
                    :: undefined | reference()}).

-record(logger, {name      :: atom(),
                 loglevel  :: loglevel(),
                 sinks     :: dict:dict(),
                 formatter :: module()}).

-record(sink, {name     :: atom(),
               loglevel :: loglevel()}).

%% API

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%% Creates the table that keeps the sinks and loggers we have been asked for,
%% as {{sink, Name}, Module, Args, Meta} and {{logger, Name}, #logger{}}. It
%% is created by ale_sup, and so belongs to it, so that it outlives us: ale_sup
%% is one_for_all, so when any of its children dies, we and every sink are
%% started afresh, and nothing but init/1, from this table, would ever start
%% the sinks and loggers again. Until it did, nothing would be logged, and
%% get_all_used_deks/0 would say that no DEKs are in use by files that still
%% use them, so they'd be dropped, leaving the files unreadable.
create_config_table() ->
    ?CONFIG_TABLE = ets:new(?CONFIG_TABLE, [named_table, public, set]),
    ok.

start_sink(Name, Module, Args) ->
    gen_server:call(?MODULE, {start_sink, Name, Module:meta(), Module, Args}, infinity).

%% Stops sink Name, if it is running, and starts it again with Module and
%% Args, in a single call. Unlike stopping it and starting it in separate
%% calls, we never see it stopped, so nothing can compile a logger that lists
%% it in between, and the loggers that log to it go on doing so once it is
%% running again: they call it by its registered name, which the new sink
%% takes.
%%
%% If the sink fails to start, the error is returned, and we don't try it again
%% with Module and Args: those are only kept once the sink has started with
%% them. But if it was running, it is still wanted as it was: it is tried
%% again, with the Module and Args it was running with, every
%% ?SINK_START_RETRY_INTERVAL, and whenever we are restarted. Until a sink of
%% that name is running:
%% - the loggers that log to it still list it, but leave it out when they are
%%   next compiled;
%% - get_all_used_deks/0 reports the DEKs that its files used when it was
%%   stopped;
%% - drop_log_deks/3 still re-encrypts the files of the running sinks, but
%%   returns an error with {Name, {error, not_running}} in it if this sink's
%%   files used any of the DEKs being dropped when it was stopped, or if it
%%   couldn't tell which they used, as nothing can re-encrypt them.
%%
%% Calling it again, say once the caller is restarted, is fine whether or not
%% we have started the sink again in the meantime.
restart_sink(Name, Module, Args) ->
    gen_server:call(?MODULE, {restart_sink, Name, Module:meta(), Module, Args},
                    infinity).

with_configuration_batching(Body) ->
    Old = freeze_compilations(),
    case Old of
        true ->
            Body();
        false ->
            try Body()
            after
                thaw_compilations()
            end
    end.

freeze_compilations() ->
    gen_server:call(?MODULE, freeze_compilations, infinity).

thaw_compilations() ->
    ok = gen_server:call(?MODULE, thaw_compilations, infinity).

start_logger(Name) ->
    start_logger(Name, ?DEFAULT_LOGLEVEL).

start_logger(Name, LogLevel) ->
    start_logger(Name, LogLevel, ?DEFAULT_FORMATTER).

start_logger(Name, LogLevel, Formatter) ->
    gen_server:call(?MODULE, {start_logger, Name, LogLevel, Formatter}).

stop_logger(Name) ->
    gen_server:call(?MODULE, {stop_logger, Name}).

add_sink(LoggerName, SinkName) ->
    add_sink(LoggerName, SinkName, debug).

add_sink(LoggerName, SinkName, LogLevel) ->
    gen_server:call(?MODULE, {add_sink, LoggerName, SinkName, LogLevel}).

set_loglevel(LoggerName, LogLevel) ->
    gen_server:call(?MODULE, {set_loglevel, LoggerName, LogLevel}).

get_loglevel(LoggerName) ->
    gen_server:call(?MODULE, {get_loglevel, LoggerName}).

set_sink_loglevel(LoggerName, SinkName, LogLevel) ->
    gen_server:call(?MODULE,
                    {set_sink_loglevel, LoggerName, SinkName, LogLevel}).

get_sink_loglevel(LoggerName, SinkName) ->
    gen_server:call(?MODULE, {get_sink_loglevel, LoggerName, SinkName}).

set_log_deks_snapshot(LogDS) ->
    gen_server:call(?MODULE, {set_log_deks_snapshot, LogDS}, infinity).

drop_log_deks(DekIdsToDrop, WorkSzThresh, Timeout) ->
    try
        gen_server:call(?MODULE,
                        {drop_log_deks, DekIdsToDrop, WorkSzThresh}, Timeout)
    catch
        exit:{timeout, _} ->
            {error, {node(), timeout}}
    end.

get_all_used_deks() ->
    gen_server:call(?MODULE, get_all_used_deks, infinity).

call_disk_sink(SinkName, Call, Timeout) ->
    try
        gen_server:call(ale_utils:sink_id(SinkName), Call, Timeout)
    catch
        exit:{noproc, _} ->
            {error, unknown_sink}
    end.

%% Like call_disk_sink/3, but never raises: for the calls ale makes to its
%% sinks from its own process, or from the drop-DEKs process linked to it. A
%% sink that dies before it replies mustn't take ale down with it: ale_sup is
%% one_for_all, so that would take every sink down too, and nothing would ever
%% start them again.
try_call_disk_sink(SinkName, Call, Timeout) ->
    try
        call_disk_sink(SinkName, Call, Timeout)
    catch
        exit:{Reason, {gen_server, call, _}} ->
            {error, {sink_failed, Reason}}
    end.

sync_sink(SinkName) ->
    call_disk_sink(SinkName, sync, infinity).

sync_all_sinks() ->
    Sinks = gen_server:call(?MODULE, get_sink_names, infinity),
    [sync_sink(SinkName) || SinkName <- Sinks],
    ok.

get_encryptable_sink_names(State) ->
    EncrSinks =
        dict:filter(
          fun(_SinkName, Metadata) ->
                  proplists:get_bool(encryption_supported, Metadata)
          end, State#state.sinks),
    dict:fetch_keys(EncrSinks).

%% Returns {SinkName, {ok, Deks} | {error, Reason}} for each stopped sink: see
%% maybe_add_historical_deks/3.
get_historical_deks(CurrLiveEcrSinks, #state{historical_deks = HistDeks}) ->
    HistSinks = dict:fetch_keys(HistDeks),
    lists:map(
      fun(SinkName) ->
              {ok, InUseDeks} = dict:find(SinkName, HistDeks),
              {SinkName, InUseDeks}
      end, HistSinks -- CurrLiveEcrSinks).

%% Returns the encryptable sinks that aren't running and whose files' DEKs we
%% have no record of: those that were running when ale_sup restarted us, and
%% have failed to start again since.
%%
%% Only a running sink can say which DEKs its files use. All we otherwise know
%% is what a sink said when we stopped it (see get_historical_deks/2). That
%% covers a sink that restart_sink/3 stopped, and then failed to start, but not
%% these sinks: we didn't stop them, they died along with us, and in any case
%% historical_deks died with us too. For example, a disk sink dies, which makes
%% ale_sup restart us and every other sink, and then can't be started again,
%% say because its log directory can't be written to just then. The files it
%% was writing until then are still on disk, encrypted with DEKs that we can't
%% list.
%%
%% If do_get_all_used_deks/1 left such a sink out, the DEKs that only its files
%% use would look unused, and be dropped, leaving the files unreadable. So it
%% fails instead, until the sink is running, which we go on trying to make it.
get_sink_names_with_unknown_deks(#state{historical_deks = HistDeks} = State) ->
    [Name || {Name, Meta, _Module, _Args} <- get_failed_sinks(State),
             proplists:get_bool(encryption_supported, Meta),
             not dict:is_key(Name, HistDeks)].

%% Returns the encryptable sinks that aren't running, but whose files on disk
%% use, or may use, any of DekIds: those of get_sink_names_with_unknown_deks/1,
%% and those that restart_sink/3 stopped, and then failed to start, unless we
%% know that their files used none of DekIds when they were stopped. Those
%% can't have come to use any of them since: nothing writes to a sink's files
%% while it isn't running.
get_not_running_sink_names_using(DekIds,
                                 #state{historical_deks = HistDeks} = State) ->
    Stopped = [Name || {Name, InUseDeks} <- dict:to_list(HistDeks),
                       may_use_any(InUseDeks, DekIds)],
    lists:usort(Stopped ++ get_sink_names_with_unknown_deks(State)).

%% Whether files that a sink being stopped said use InUseDeks, as
%% maybe_add_historical_deks/3 got it, may use any of DekIds.
may_use_any({ok, InUseDeks}, DekIds) ->
    lists:any(fun (DekId) -> lists:member(DekId, InUseDeks) end, DekIds);
may_use_any({error, _}, _DekIds) ->
    true.

%% Returns {Name, Meta, Module, Args} for each sink we have been asked for.
get_wanted_sinks() ->
    [{Name, Meta, Module, Args} ||
        {{sink, Name}, Module, Args, Meta}
            <- ets:match_object(?CONFIG_TABLE, {{sink, '_'}, '_', '_', '_'})].

%% Like get_wanted_sinks/0, for the sinks that aren't running. They were
%% running, and then failed to start again, either after ale_sup restarted us
%% (see restore_config/2) or from restart_sink/3. We go on trying to start
%% them, as they were, every ?SINK_START_RETRY_INTERVAL.
get_failed_sinks(#state{sinks=Sinks}) ->
    [Sink || {Name, _Meta, _Module, _Args} = Sink <- get_wanted_sinks(),
             not dict:is_key(Name, Sinks)].

is_failed_sink(Name, #state{sinks=Sinks}) ->
    ets:member(?CONFIG_TABLE, {sink, Name}) andalso
        not dict:is_key(Name, Sinks).

do_set_log_deks_snapshot(LogsDS, State) ->
    set_global_log_deks_snapshot(LogsDS),
    EncryptableSinks = get_encryptable_sink_names(State),
    RVs =
        lists:map(
          fun(SinkName) ->
                  {SinkName,
                   try_call_disk_sink(SinkName, notify_active_key_updt,
                                      infinity)}
          end, EncryptableSinks),

    Failures = [Result || {_Sink, R} = Result <- RVs, R =/= ok],
    case Failures of
        [] ->
            ok;
        _ ->
            {error, Failures}
    end.

try_drop_deks_work(Work, From, #state{drop_deks_ref = undefined} = State) ->
    {Pid, Ref} =
        proc_lib:spawn_opt(
            fun() ->
                try Work() of
                    Res ->
                        gen_server:reply(From, Res)
                    catch
                        C:E:ST ->
                            ale:error(?ALE_LOGGER, "DropDeks process failed",
                                      [C,E,ST]),
                            gen_server:reply(From, {error, {C, E}})
                end
            end, [link, monitor]),
    State#state{drop_deks_ref = {Pid, Ref}};
try_drop_deks_work(_Work, From, State) ->
    gen_server:reply(From, {error, retry}),
    State.

%% An encryptable sink that isn't running, and whose files may use any of the
%% DEKs being dropped, gets {error, not_running}, so we return an error even
%% once the running sinks have re-encrypted their files: only a running sink
%% can re-encrypt its files. One whose files we know use none of them has
%% nothing to re-encrypt, so is left out: see
%% get_not_running_sink_names_using/2.
do_drop_log_deks(DekIdsToDrop, WorkSzThresh, From, State) ->
    EncryptableSinks = get_encryptable_sink_names(State),
    NotRunningSinks = get_not_running_sink_names_using(DekIdsToDrop, State),

    CallDropSink =
        fun(SinkName) ->
            DropArgs = {drop_log_deks, DekIdsToDrop, WorkSzThresh},
            case try_call_disk_sink(SinkName, DropArgs, infinity) of
                {error, _} = E ->
                    {E, 0};
                {_Rv, _Count} = Res ->
                    Res
            end
        end,

    DropDek =
        fun DoDrop(SinkName, _, _, start) ->
                {Rv, FilesLeftCount} = CallDropSink(SinkName),
                DoDrop(SinkName, FilesLeftCount + 1, FilesLeftCount, Rv);
            DoDrop(_SinkName, _PrevCount, _Count, {error, _} = Result) ->
                Result;
            DoDrop(_SinkName, _PrevCount, 0, ok) ->
                ok;
            DoDrop(SinkName, PrevCount, Count, ok) when Count < PrevCount ->
                %% Note that a caller should never attempt to drop an active
                %% DEK, and if there are files that are using the
                %% a DEK in DekIdsToDrop, each iteration at least one file
                %% will get re-encrypted with the active DEK and the NewCount
                %% will be lower than the PrevCount after the call to drop.
                %% If an attempt to drop an active DEK takes place, the
                %% subsequent case takes care of it by giving error
                {Rv, NewCount} = CallDropSink(SinkName),
                DoDrop(SinkName, Count, NewCount, Rv);
            DoDrop(_SinkName, _PrevCount, _Count, _Result) ->
                {error, drop_dek_failed}
        end,

    Work =
        fun() ->
                RVs =
                    lists:map(
                      fun(SinkName) ->
                              {SinkName, DropDek(SinkName, 0, 0, start)}
                      end, EncryptableSinks) ++
                    [{SinkName, {error, not_running}} ||
                        SinkName <- NotRunningSinks],

                Errors = [Result || {_Sink, R} = Result <- RVs, R =/= ok],
                case Errors of
                    [] ->
                        ok;
                    _ ->
                        {error, Errors}
                end
        end,

    try_drop_deks_work(Work, From, State).

%% Fails if any sink, running, stopped, or failed to start again after a
%% restart, can't tell which DEKs its files use, rather than leave out DEKs
%% that may still be in use.
do_get_all_used_deks(State) ->
    EncryptableSinks = get_encryptable_sink_names(State),
    RVs =
        lists:map(
          fun(SinkName) ->
                  {SinkName,
                   try_call_disk_sink(SinkName, get_in_use_deks, infinity)}
          end, EncryptableSinks) ++
        get_historical_deks(EncryptableSinks, State) ++
        [{SinkName, {error, not_running}} ||
            SinkName <- get_sink_names_with_unknown_deks(State)],

    case [Failure || {_Sink, {error, _}} = Failure <- RVs] of
        [] ->
            InUseDeks = [Deks || {_Sink, {ok, Deks}} <- RVs],
            {ok, lists:usort(lists:append(InUseDeks))};
        Failures ->
            {error, Failures}
    end.

init_log_encryption_ds(LogDS) ->
    set_global_log_deks_snapshot(LogDS).

get_sink_ds(_SinkId) ->
    get_global_log_deks_snapshot().

set_global_log_deks_snapshot(LogsDs) ->
    persistent_term:put(log_deks_snapshot, LogsDs).

get_global_log_deks_snapshot() ->
    persistent_term:get(log_deks_snapshot, undefined).

get_encryption_cb(CbType) ->
    CBs = persistent_term:get(ale_encryption_callbacks, undefined),
    #{CbType := Callback} = CBs,
    Callback.

create_no_deks_snapshot() ->
    Callback = get_encryption_cb(create_no_deks_snapshot),
    Callback().

file_encrypt_state_match(DS, EncrState) ->
    Callback = get_encryption_cb(file_encrypt_state_match),
    Callback(DS, EncrState).

validate_encr_file_with_ds(Path, DS) ->
    Callback = get_encryption_cb(validate_encr_file_with_ds),
    Callback(Path, DS).

is_file_encrypted(Path) ->
    Callback = get_encryption_cb(is_file_encrypted),
    Callback(Path).

file_encrypt_init(DS) ->
    Callback = get_encryption_cb(file_encrypt_init),
    Callback(DS).

file_encrypt_finish(EncrState) ->
    Callback = get_encryption_cb(file_encrypt_finish),
    Callback(EncrState).

file_encrypt_cont(Path, Offset, DS) ->
    Callback = get_encryption_cb(file_encrypt_cont),
    Callback(Path, Offset, DS).

file_encrypt_chunk(Data, EncrState) ->
    Callback = get_encryption_cb(file_encrypt_chunk),
    Callback(Data, EncrState).

reencrypt_file(FromPath, ToPath, DS, Opts) ->
    Callback = get_encryption_cb(reencrypt_file),
    Callback(FromPath, ToPath, DS, Opts).

get_in_use_deks(FilePaths) ->
    Callback = get_encryption_cb(get_in_use_deks),
    Callback(FilePaths).

get_effective_loglevel(LoggerName) ->
    call_logger_impl(LoggerName, get_effective_loglevel, []).

is_loglevel_enabled(LoggerName, LogLevel) ->
    call_logger_impl(LoggerName, is_loglevel_enabled, [LogLevel]).


debug(LoggerName, Msg) ->
    xdebug(LoggerName, undefined, Msg, []).

debug(LoggerName, Fmt, Args) ->
    xdebug(LoggerName, undefined, Fmt, Args).

debug(LoggerName, Fmt, Args, Opts) ->
    xdebug(LoggerName, undefined, Fmt, Args, Opts).

xdebug(LoggerName, Data, Fmt, Args) ->
    xdebug(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, []).

xdebug(LoggerName, {M, F, L}, Data, Fmt, Args) ->
    xdebug(LoggerName, {M, F, L}, Data, Fmt, Args, []);
xdebug(LoggerName, Data, Fmt, Args, Opts) ->
    xdebug(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, Opts).

-spec xdebug(atom(), {module(), atom(), integer()},
             term(), io:format(), [term()], Options) -> term() when
      Options :: [Option],
      Option :: {'chars_limit', integer()}.
xdebug(LoggerName, {M, F, L}, Data, Fmt, Args, Opts) ->
    call_logger_impl(LoggerName, xdebug, [M, F, L, Data, Fmt, Args, Opts]).


info(LoggerName, Msg) ->
    xinfo(LoggerName, undefined, Msg, []).

info(LoggerName, Fmt, Args) ->
    xinfo(LoggerName, undefined, Fmt, Args).

info(LoggerName, Fmt, Args, Opts) ->
    xinfo(LoggerName, undefined, Fmt, Args, Opts).

xinfo(LoggerName, Data, Fmt, Args) ->
    xinfo(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, []).

xinfo(LoggerName, {M, F, L}, Data, Fmt, Args) ->
    xinfo(LoggerName, {M, F, L}, Data, Fmt, Args, []);
xinfo(LoggerName, Data, Fmt, Args, Opts) ->
    xinfo(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, Opts).

-spec xinfo(atom(), {module(), atom(), integer()},
            term(), io:format(), [term()], Options) -> term() when
      Options :: [Option],
      Option :: {'chars_limit', integer()}.
xinfo(LoggerName, {M, F, L}, Data, Fmt, Args, Opts) ->
    call_logger_impl(LoggerName, xinfo, [M, F, L, Data, Fmt, Args, Opts]).


warn(LoggerName, Msg) ->
    xwarn(LoggerName, undefined, Msg, []).

warn(LoggerName, Fmt, Args) ->
    xwarn(LoggerName, undefined, Fmt, Args).

warn(LoggerName, Fmt, Args, Opts) ->
    xwarn(LoggerName, undefined, Fmt, Args, Opts).

xwarn(LoggerName, Data, Fmt, Args) ->
    xwarn(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, []).

xwarn(LoggerName, {M, F, L}, Data, Fmt, Args) ->
    xwarn(LoggerName, {M, F, L}, Data, Fmt, Args, []);
xwarn(LoggerName, Data, Fmt, Args, Opts) ->
    xwarn(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, Opts).

-spec xwarn(atom(), {module(), atom(), integer()},
            term(), io:format(), [term()], Options) -> term() when
      Options :: [Option],
      Option :: {'chars_limit', integer()}.
xwarn(LoggerName, {M, F, L}, Data, Fmt, Args, Opts) ->
    call_logger_impl(LoggerName, xwarn, [M, F, L, Data, Fmt, Args, Opts]).


error(LoggerName, Msg) ->
    xerror(LoggerName, undefined, Msg, []).

error(LoggerName, Fmt, Args) ->
    xerror(LoggerName, undefined, Fmt, Args).

error(LoggerName, Fmt, Args, Opts) ->
    xerror(LoggerName, undefined, Fmt, Args, Opts).

xerror(LoggerName, Data, Fmt, Args) ->
    xerror(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, []).

xerror(LoggerName, {M, F, L}, Data, Fmt, Args) ->
    xerror(LoggerName, {M, F, L}, Data, Fmt, Args, []);
xerror(LoggerName, Data, Fmt, Args, Opts) ->
    xerror(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, Opts).

-spec xerror(atom(), {module(), atom(), integer()},
             term(), io:format(), [term()], Options) -> term() when
      Options :: [Option],
      Option :: {'chars_limit', integer()}.
xerror(LoggerName, {M, F, L}, Data, Fmt, Args, Opts) ->
    call_logger_impl(LoggerName, xerror, [M, F, L, Data, Fmt, Args, Opts]).


critical(LoggerName, Msg) ->
    xcritical(LoggerName, undefined, Msg, []).

critical(LoggerName, Fmt, Args) ->
    xcritical(LoggerName, undefined, Fmt, Args).

critical(LoggerName, Fmt, Args, Opts) ->
    xcritical(LoggerName, undefined, Fmt, Args, Opts).

xcritical(LoggerName, Data, Fmt, Args) ->
    xcritical(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, []).

xcritical(LoggerName, {M, F, L}, Data, Fmt, Args) ->
    xcritical(LoggerName, {M, F, L}, Data, Fmt, Args, []);
xcritical(LoggerName, Data, Fmt, Args, Opts) ->
    xcritical(LoggerName, {unknown, unknown, -1}, Data, Fmt, Args, Opts).

-spec xcritical(atom(), {module(), atom(), integer()},
                term(), io:format(), [term()], Options) -> term() when
      Options :: [Option],
      Option :: {'chars_limit', integer()}.
xcritical(LoggerName, {M, F, L}, Data, Fmt, Args, Opts) ->
    call_logger_impl(LoggerName, xcritical, [M, F, L, Data, Fmt, Args, Opts]).

sync(LoggerName) ->
    call_logger_impl(LoggerName, sync, []).

capture_logging_diagnostics() ->
    #state{sinks = Sinks, loggers = Loggers} = gen_server:call(?MODULE, get_state),
    LoggersD = [{N,
                 [{loglevel, L},
                  {formatter, F},
                  {sinks, [{SN, SL}
                           || {_, #sink{name = SN, loglevel = SL}} <- dict:to_list(LSinks)]}]}
                || {_, #logger{name = N,
                               loglevel = L,
                               sinks = LSinks,
                               formatter = F}} <- dict:to_list(Loggers)],
    [{sinks, dict:to_list(Sinks)},
     {loggers, LoggersD}].

%%%-----------------------------------------------------------------
%%% Callbacks for logger
%%%-----------------------------------------------------------------
-spec adding_handler(logger:handler_config()) ->
    {ok, logger:handler_config()} | {error, term()}.
adding_handler(Config) ->
    {ok, Config}.

-spec removing_handler(logger:handler_config()) -> ok.
removing_handler(#{id:=Logger}) ->
    gen_server:cast(?MODULE, {removing_handler, Logger}),
    ok.

%% Never raises. logger removes a handler whose log/2 raises, from whichever
%% process happened to be logging. When a sink we log to is down (say, while
%% ale_sup restarts) that is lots of processes at once, for both of our
%% handlers, and logger's removals of different handlers aren't safe against
%% each other (see ensure_logger_handlers/0): they can leave one of our
%% handlers installed but never called. We'd only put the handler back anyway,
%% so just drop the event.
-spec log(logger:log_event(), logger:handler_config()) -> ok.
log(#{level:=Level, msg:=Msg, meta:=Meta}, #{id:=Logger}) ->
    try
        ale_error_logger_handler:log(Logger, Level, Msg, Meta)
    catch
        C:R ->
            %% straight to our sinks, not through logger, so this can't
            %% recurse; it may well fail too, for the same reason
            catch ale:error(?ALE_LOGGER, "Failed to log a ~p event via ~p: ~p",
                            [Level, Logger, {C, R}], [{chars_limit, 1000}]),
            ok
    end.
%%%-----------------------------------------------------------------
%%% End: Callbacks for logger
%%%-----------------------------------------------------------------

%%%-----------------------------------------------------------------
%%% Callbacks for gen_server
%%%-----------------------------------------------------------------
init([]) ->
    %% what we had been asked for, if ale_sup has restarted us
    Config = ets:tab2list(?CONFIG_TABLE),

    State = #state{sinks=dict:new(),
                   loggers=dict:new(),
                   historical_deks=dict:new(),
                   drop_deks_ref=undefined},

    %% The default loggers are started here, and saved like any other logger,
    %% only if the table doesn't have them yet: on the VM's first start, or
    %% after stop_logger/1. Those that ale_sup restarted us with are left to
    %% restore_config/2, like the others. Starting them afresh would save
    %% them with no sinks over the ones in the table, and should we die
    %% before restore_config/2 had put those back, the next init/1 would find
    %% only these, and the loggers would have lost their sinks for good. It
    %% would also compile them with no sinks, only for restore_config/2 to
    %% compile them again with their sinks, leaving them logging nowhere in
    %% between. Until restore_config/2 puts them back, once their sinks are
    %% running again, their modules from before the restart, still loaded, go
    %% on logging to those sinks by name. So nothing in init/1 may log to them
    %% before then: it would call sinks that aren't running yet.
    State3 = lists:foldl(fun start_default_logger/2, State,
                         [Name || Name <- [?ERROR_LOGGER, ?ALE_LOGGER,
                                           ?TRACE_LOGGER],
                                  not lists:keymember({logger, Name}, 1,
                                                      Config)]),

    lists:foreach(fun remove_handler_in_init/1, [?ERROR_LOGGER, ?TRACE_LOGGER]),

    %% Erlang starts this for us when we disable default handler.
    _ = logger:remove_handler(simple),

    case application:get_env(ale, encryption_callbacks) of
        {ok, EncrCBs} ->
            persistent_term:put(ale_encryption_callbacks,
                                EncrCBs);
        _ ->
            persistent_term:put(ale_encryption_callbacks,
                                default_encr_disabled_cbs())
    end,

    %% once the sinks can encrypt, and before our handlers pass on events
    State4 = restore_config(Config, State3),

    ok = set_error_logger_handler(),
    ok = set_noisy_progress_reports_handler(),
    {ok, maybe_schedule_sink_start_retry(
           State4#state{periodic_handler_check_timer =
                            schedule_periodic_handler_check()})}.

default_encr_disabled_cbs() ->
    #{create_no_deks_snapshot =>
          fun() ->
                  #{}
          end,
      file_encrypt_state_match =>
          fun(_DS, _EncrState) ->
                  true
          end,
      validate_encr_file_with_ds =>
          fun(_Path, _DS) ->
                  true
          end,
      is_file_encrypted =>
          fun(_Path) ->
                  false
          end,
      file_encrypt_init =>
          fun(_DS) ->
                  {ok, {<<>>, #{}}}
          end,
      file_encrypt_finish =>
          fun(_EncrState) ->
                  <<>>
          end,
      file_encrypt_cont =>
          fun(_Path, _Offset, _DS) ->
                  {ok, #{}}
          end,
      file_encrypt_chunk =>
          fun(Data, EncrState) ->
                  {Data, EncrState}
          end,
      reencrypt_file =>
          fun(_FromPath, _ToPath, _DS, _Opts) ->
                  ok
          end,
      get_in_use_deks =>
          fun(_FilePaths) ->
                  []
          end}.

handle_call(get_state, _From, State) ->
    {reply, State, State};

handle_call({start_sink, Name, SinkMeta, Module, Args}, _From, State) ->
    RV = do_start_sink(Name, SinkMeta, Module, Args, State),
    handle_result(RV, State);

handle_call({restart_sink, Name, SinkMeta, Module, Args}, _From, State) ->
    {RV, NewState} = do_restart_sink(Name, SinkMeta, Module, Args, State),
    {reply, RV, maybe_schedule_sink_start_retry(NewState)};

handle_call({start_logger, Name, LogLevel, Formatter}, _From, State) ->
    RV = do_start_logger(Name, LogLevel, Formatter, State),
    handle_result(RV, State);

handle_call({stop_logger, Name}, _From, State) ->
    RV = do_stop_logger(Name, State),
    handle_result(RV, State);

handle_call({add_sink, LoggerName, SinkName, LogLevel},
            _From, State) ->
    RV = do_add_sink(LoggerName, SinkName, LogLevel, State),
    handle_result(RV, State);

handle_call({set_loglevel, LoggerName, LogLevel}, _From, State) ->
    RV = do_set_loglevel(LoggerName, LogLevel, State),
    handle_result(RV, State);

handle_call({get_loglevel, LoggerName}, _From, State) ->
    RV = do_get_loglevel(LoggerName, State),
    handle_result(RV, State);

handle_call({set_sink_loglevel, LoggerName, SinkName, LogLevel},
            _From, State) ->
    RV = do_set_sink_loglevel(LoggerName, SinkName, LogLevel, State),
    handle_result(RV, State);

handle_call({get_sink_loglevel, LoggerName, SinkName}, _From, State) ->
    RV = do_get_sink_loglevel(LoggerName, SinkName, State),
    handle_result(RV, State);

handle_call(get_sink_names, _From, State) ->
    {reply, dict:fetch_keys(State#state.sinks), State};

handle_call({set_log_deks_snapshot, LogDS}, _From, State) ->
    {reply, do_set_log_deks_snapshot(LogDS, State), State};

handle_call({drop_log_deks, DekIdsToDrop, WorkSzThresh}, From, State) ->
    NewState = do_drop_log_deks(DekIdsToDrop, WorkSzThresh, From, State),
    {noreply, NewState};

handle_call(get_all_used_deks, _From, State) ->
    {reply, do_get_all_used_deks(State), State};

handle_call(freeze_compilations, _From, State) ->
    {reply, State#state.compile_frozen, State#state{compile_frozen = true}};

handle_call(thaw_compilations, _From, State) ->
    case State#state.compile_frozen of
        false ->
            {reply, ok, State};
        true ->
            [just_compile_logger(State, Logger)
             || {_, Logger} <- dict:to_list(State#state.loggers)],
            {reply, ok, State#state{compile_frozen = false}}
    end;

handle_call(_Request, _From, State) ->
    {reply, ok, State}.

%% Sent by our removing_handler/1, when somebody other than init/1 removes one
%% of our handlers (init/1 drops the casts its own removals provoke: see
%% remove_handler_in_init/1). That only happens when somebody removes it
%% explicitly with logger:remove_handler/1: logger itself only removes a
%% handler whose log/2 raises, which ours never does. So just log it; the
%% periodic check in handle_info/2 puts the handler back.
handle_cast({removing_handler, Logger}, State) ->
    ale:error(?ALE_LOGGER, "Logger handler ~p is being removed. It will be "
              "set up again within ~bs.",
              [Logger, ?HANDLER_PERIODIC_CHECK_INTERVAL div 1000]),
    {noreply, State};
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', Ref, process, Pid, _Reason},
            #state{drop_deks_ref = {Pid, Ref}} = State) ->
    {noreply, State#state{drop_deks_ref = undefined}};
%% Puts back our logger handlers if they have been removed, and catches
%% removals we were never told about, for instance ones made while this
%% process was restarting.
%%
%% Anybody can send us this message, not just our timer. So cancel the timer
%% we have and drop any more of the message that is queued before we set a
%% new timer, or else every extra message would start another chain of
%% checks.
handle_info(periodic_check_logger_handlers,
    #state{periodic_handler_check_timer = TRef} = State) ->
    cancel_timer(TRef, periodic_check_logger_handlers),
    ok = ensure_logger_handlers(),
    {noreply, State#state{periodic_handler_check_timer =
    schedule_periodic_handler_check()}};
%% Tries again to start the sinks that failed to start. As above, anybody can
%% send us this message.
handle_info(retry_sink_starts, #state{sink_start_retry_timer = TRef} = State) ->
    cancel_timer(TRef, retry_sink_starts),
    {NewState, Failed} = start_sinks(get_failed_sinks(State), State),
    log_sink_start_failures(Failed),
    {noreply, maybe_schedule_sink_start_retry(
                NewState#state{sink_start_retry_timer = undefined})};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.
%%%-----------------------------------------------------------------
%%% End: Callbacks for gen_server
%%%-----------------------------------------------------------------

ensure_sink(SinkName, #state{sinks=Sinks} = _State, Fn) ->
    case dict:find(SinkName, Sinks) of
        {ok, _} ->
            Fn();
        error ->
            {error, unknown_sink}
    end.

ensure_sink_with_meta(SinkName, #state{sinks=Sinks} = _State, Fn) ->
    case dict:find(SinkName, Sinks) of
        {ok, Meta} ->
            Fn(Meta);
        error ->
            {error, unknown_sink}
    end.

ensure_logger(LoggerName, #state{loggers=Loggers} = _State, Fn) ->
    case dict:find(LoggerName, Loggers) of
        {ok, Logger} ->
            Fn(Logger);
        error ->
            {error, unknown_logger}
    end.

handle_result(Result, OldState) ->
    case Result of
        {ok, NewState} ->
            {reply, ok, NewState};
        {{ok, RV}, NewState} ->
            {reply, {ok, RV}, NewState};
        _Other ->
            {reply, Result, OldState}
    end.

%% The sink is wanted, that is, kept in ?CONFIG_TABLE to be started again
%% after a restart, only once it starts. If it fails to, the table is left as
%% it was, so we don't try it again, unless we were trying already (see
%% get_failed_sinks/1): the caller does, and would get duplicate_sink if we
%% got there first.
do_start_sink(Name, SinkMeta, Module, Args, State) ->
    do_start_sink(Name, SinkMeta, Module, Args, is_failed_sink(Name, State),
                  State).

%% RecompileLoggers is whether the loggers that list the sink are compiled
%% again once it is running. They have to be if the sink had failed to start,
%% that is, was one of get_failed_sinks/1, as they may then have been compiled
%% to leave it out (see just_compile_logger/2); or, for do_restart_sink/5, if
%% it was running with other meta than the new sink's, as they were compiled
%% with that. Otherwise no logger lists it, or, for do_restart_sink/5, they
%% are compiled to log to it already: it was running, with the same meta, and
%% they call it by its registered name, which the new sink takes. start_sinks/2
%% passes false, and compiles the loggers itself, once it has started all the
%% sinks it was given.
do_start_sink(Name, SinkMeta, Module, Args, RecompileLoggers,
              #state{sinks=Sinks,
                     historical_deks = HistoricalDeks} = State) ->
    case dict:find(Name, Sinks) of
        {ok, _} ->
            {error, duplicate_sink};
        error ->
            SinkId = ale_utils:sink_id(Name),
            Args1 = [SinkId | Args],

            RV = ale_dynamic_sup:start_child(SinkId, Module, Args1),
            case RV of
                {ok, _} ->
                    true = ets:insert(?CONFIG_TABLE,
                                      {{sink, Name}, Module, Args, SinkMeta}),
                    NewSinks = dict:store(Name, SinkMeta, Sinks),
                    UpdtHistDeks = dict:erase(Name, HistoricalDeks),
                    NewState =
                        State#state{sinks=NewSinks,
                                    historical_deks = UpdtHistDeks},
                    case RecompileLoggers of
                        true ->
                            {ok, recompile_loggers_using([Name], NewState)};
                        false ->
                            {ok, NewState}
                    end;
                _Other ->
                    RV
            end
    end.

%% Remembers which DEKs the files of a sink being stopped use, for
%% do_get_all_used_deks/1. If the sink can't tell us (it is down, or dies
%% before it replies), the sink is stopped all the same, and the error is what
%% gets remembered: do_get_all_used_deks/1 then fails until a sink of that name
%% is started again.
maybe_add_historical_deks(_IsEncryptable = true, SinkName,
                          #state{historical_deks = OldHistory} = State) ->
    InUseDeks = try_call_disk_sink(SinkName, get_in_use_deks, infinity),
    case InUseDeks of
        {ok, _} ->
            ok;
        {error, _} ->
            ale:error(?ALE_LOGGER,
                      "Failed to get the DEKs in use by sink ~p, which is "
                      "being stopped: ~p. Listing the DEKs in use will fail "
                      "until a sink of that name is started again.",
                      [SinkName, InUseDeks])
    end,
    NewHistory = dict:store(SinkName, InUseDeks, OldHistory),
    State#state{historical_deks = NewHistory};
maybe_add_historical_deks(_IsEncryptable = false, _SinkName, State) ->
    State.

do_stop_sink(Name, #state{sinks=Sinks} = State0) ->
    ensure_sink_with_meta(
      Name, State0,
      fun (Meta) ->
              SinkId = ale_utils:sink_id(Name),
              IsEncryptable = proplists:get_bool(encryption_supported, Meta),
              State1 = maybe_add_historical_deks(IsEncryptable, Name, State0),
              ok = ale_dynamic_sup:stop_child(SinkId),
              NewSinks = dict:erase(Name, Sinks),
              NewState = State1#state{sinks=NewSinks},
              {ok, NewState}
      end).

%% Returns {Reply, NewState}. See restart_sink/3.
%%
%% A sink that was running, and fails to start again, stays stopped, but keeps
%% its entry in ?CONFIG_TABLE, as do_start_sink/6 only replaces it once the
%% sink starts. So it is one of get_failed_sinks/1, and is tried again as it
%% was.
%%
%% The loggers that list a sink that was running were compiled with its meta,
%% which decides, for one, whether they cast to it or call it. So should the
%% new sink's meta differ, say because Module does, they are compiled again
%% once it is running, as they are for a sink that had failed to start.
do_restart_sink(Name, SinkMeta, Module, Args,
                #state{sinks=Sinks} = State) ->
    %% before do_stop_sink/2 makes a running sink look like a failed one
    RecompileLoggers =
        case dict:find(Name, Sinks) of
            {ok, OldMeta} ->
                OldMeta =/= SinkMeta;
            error ->
                is_failed_sink(Name, State)
        end,
    State1 = case do_stop_sink(Name, State) of
                 {ok, StoppedState} ->
                     StoppedState;
                 {error, unknown_sink} ->
                     State
             end,
    case do_start_sink(Name, SinkMeta, Module, Args, RecompileLoggers,
                       State1) of
        {ok, NewState} ->
            {ok, NewState};
        Error ->
            {Error, State1}
    end.

%% Starts each of Sinks, as listed by get_wanted_sinks/0. Returns the new state
%% and {Name, Error} for each sink that failed to start.
%%
%% Sinks are wanted but not running: those of get_failed_sinks/1, or, from
%% restore_config/2, all the sinks we had. So the loggers that list them have
%% to be compiled again once they are running (see do_start_sink/6). Rather
%% than compile a logger as each of its sinks starts, which could be once for
%% each of Sinks, we compile it once, when all of Sinks that start are
%% running. Compiling a logger can take a good part of a second, in which we
%% can't answer anybody, and a logger often lists several sinks that fail to
%% start together, say because their directory can't be written to.
start_sinks(Sinks, State) ->
    {State1, Started, Failed} =
        lists:foldl(
          fun ({Name, Meta, Module, Args},
               {StateAcc, StartedAcc, FailedAcc}) ->
                  case do_start_sink(Name, Meta, Module, Args, false,
                                     StateAcc) of
                      {ok, NewState} ->
                          {NewState, [Name | StartedAcc], FailedAcc};
                      Error ->
                          {StateAcc, StartedAcc, [{Name, Error} | FailedAcc]}
                  end
          end, {State, [], []}, Sinks),
    {recompile_loggers_using(Started, State1), Failed}.

%% Compiles again, once each, the loggers that list any of SinkNames.
recompile_loggers_using(SinkNames, #state{loggers=Loggers} = State) ->
    dict:fold(
      fun (_LoggerName, #logger{sinks=Sinks} = Logger, StateAcc) ->
              case lists:any(fun (Name) -> dict:is_key(Name, Sinks) end,
                             SinkNames) of
                  true ->
                      compile(StateAcc, Logger);
                  false ->
                      StateAcc
              end
      end, State, Loggers).

%% Starts again the sinks and loggers in Config, which we had been asked for
%% before ale_sup restarted us (see create_config_table/0).
%%
%% Whoever asked for these sinks was told that they had started, and has no
%% reason to ask again. So a sink that fails to start here stays in
%% ?CONFIG_TABLE, and is tried again every ?SINK_START_RETRY_INTERVAL until it
%% starts (see get_failed_sinks/1). Until then, the loggers that list it leave
%% it out, listing the DEKs in use fails, and dropping DEKs returns an error
%% for it: see get_sink_names_with_unknown_deks/1.
restore_config([], State) ->
    State;
restore_config(Config, State) ->
    Sinks = [{Name, Meta, Module, Args} ||
                {{sink, Name}, Module, Args, Meta} <- Config],
    Loggers = [Logger || {{logger, _Name}, Logger} <- Config],
    {State1, Failed} = start_sinks(Sinks, State),
    %% among these are the default loggers, which init/1 left to us
    State2 = lists:foldl(fun (Logger, StateAcc) ->
                                 compile(StateAcc, Logger)
                         end, State1, Loggers),
    %% only now that the loggers log to the sinks again
    ale:warn(?ALE_LOGGER, "Restarted. Started again ~b of ~b sinks, and ~b "
             "loggers.", [length(Sinks) - length(Failed), length(Sinks),
                          length(Loggers)]),
    log_sink_start_failures(Failed),
    State2.

log_sink_start_failures([]) ->
    ok;
log_sink_start_failures(Failed) ->
    ale:error(?ALE_LOGGER, "Failed to start sinks: ~p. Will try again in ~bs. "
              "Until then, they aren't logged to, and listing the DEKs in use "
              "and dropping DEKs may fail.",
              [Failed, ?SINK_START_RETRY_INTERVAL div 1000]).

maybe_schedule_sink_start_retry(#state{sink_start_retry_timer = undefined} =
                                    State) ->
    case get_failed_sinks(State) of
        [] ->
            State;
        _ ->
            TRef = erlang:send_after(?SINK_START_RETRY_INTERVAL, self(),
                                     retry_sink_starts),
            State#state{sink_start_retry_timer = TRef}
    end;
maybe_schedule_sink_start_retry(State) ->
    State.

%% Starts one of the default loggers, with no sinks, and saves it. init/1 does
%% so only when the table doesn't have it yet.
start_default_logger(Name, State) ->
    {ok, NewState} = do_start_logger(Name, ?DEFAULT_LOGLEVEL,
                                     ?DEFAULT_FORMATTER, State),
    NewState.

do_start_logger(Name, LogLevel, Formatter, State) ->
    case is_valid_loglevel(LogLevel) of
        true ->
            do_start_logger_tail(Name, LogLevel, Formatter, State);
        false ->
            {error, badarg}
    end.

do_start_logger_tail(Name, LogLevel, Formatter,
                     #state{loggers=Loggers} = State) ->
    case dict:find(Name, Loggers) of
        {ok, _Logger} ->
            {error, duplicate_logger};
        error ->
            Logger = #logger{name=Name,
                             loglevel=LogLevel,
                             sinks=dict:new(),
                             formatter=Formatter},

            {ok, compile(State, Logger)}
    end.

do_stop_logger(Name, #state{loggers=Loggers} = State) ->
    ensure_logger(
      Name, State,
      fun (_Logger) ->
              NewLoggers = dict:erase(Name, Loggers),
              State1 = State#state{loggers=NewLoggers},
              true = ets:delete(?CONFIG_TABLE, {logger, Name}),
              {ok, State1}
      end).

do_add_sink(LoggerName, SinkName, LogLevel, State) ->
    case is_valid_loglevel(LogLevel) of
        true ->
            do_add_sink_tail(LoggerName, SinkName, LogLevel, State);
        false ->
            {error, badarg}
    end.

do_add_sink_tail(LoggerName, SinkName, LogLevel, State) ->
    ensure_logger(
      LoggerName, State,
      fun (#logger{sinks=Sinks} = Logger) ->
              ensure_sink(
                SinkName, State,
                fun () ->
                        Sink = #sink{name=SinkName,
                                     loglevel=LogLevel},

                        NewSinks = dict:store(SinkName, Sink, Sinks),
                        NewLogger = Logger#logger{sinks=NewSinks},
                        NewState = compile(State, NewLogger),

                        {ok, NewState}
                end)
      end).

do_set_loglevel(LoggerName, LogLevel, State) ->
    case is_valid_loglevel(LogLevel) of
        true ->
            do_set_loglevel_tail(LoggerName, LogLevel, State);
        false ->
            {error, badarg}
    end.

do_set_loglevel_tail(LoggerName, LogLevel, State) ->
    ensure_logger(
      LoggerName, State,
      fun (#logger{loglevel=CurrentLogLevel} = Logger) ->
              case LogLevel of
                  CurrentLogLevel ->
                      {ok, State};
                  _ ->
                      NewLogger = Logger#logger{loglevel=LogLevel},
                      NewState = compile(State, NewLogger),

                      {ok, NewState}
              end
      end).

do_get_loglevel(LoggerName, State) ->
    ensure_logger(
      LoggerName, State,
      fun (#logger{loglevel=LogLevel}) ->
              {{ok, LogLevel}, State}
      end).

do_set_sink_loglevel(LoggerName, SinkName, LogLevel, State) ->
    case is_valid_loglevel(LogLevel) of
        true ->
            do_set_sink_loglevel_tail(LoggerName, SinkName, LogLevel, State);
        false ->
            {error, badarg}
    end.

do_set_sink_loglevel_tail(LoggerName, SinkName, LogLevel, State) ->
    ensure_logger(
      LoggerName, State,
      fun (#logger{sinks=Sinks} = Logger) ->
              ensure_sink(
                SinkName, State,
                fun () ->
                        case dict:find(SinkName, Sinks) of
                            {ok, #sink{loglevel=LogLevel}} ->   % bound above
                                {ok, State};
                            {ok, Sink} ->
                                NewSink = Sink#sink{loglevel=LogLevel},

                                NewSinks = dict:store(SinkName, NewSink, Sinks),
                                NewLogger = Logger#logger{sinks=NewSinks},
                                NewState = compile(State, NewLogger),
                                {ok, NewState};
                            error ->
                                {error, bad_sink}
                        end
                end)
      end).

do_get_sink_loglevel(LoggerName, SinkName, State) ->
    ensure_logger(
      LoggerName, State,
      fun (#logger{sinks=Sinks}) ->
              ensure_sink(
                SinkName, State,
                fun () ->
                        case dict:find(SinkName, Sinks) of
                            {ok, #sink{loglevel=LogLevel}} ->
                                LogLevel;
                            error ->
                                {error, bad_sink}
                        end
                end)
      end).

noisy_supervisors() ->
    [tls_dyn_connection_sup].

perform_action(log, Log) ->
    Log;
perform_action(stop, _Log) ->
    stop.

%% sup_names could be local names: {local, Name} or global names: {global, Name}
%% or of the type used here in supervisor_bridge code:
%%
%% https://github.com/erlang/otp/blob/b5e045c8c3bbeb6ad6f66e38cf7140c045890d00/
%% lib/stdlib/src/supervisor_bridge.erl#L99

get_sup_name({Pid, Name}) when is_pid(Pid) ->
    Name;
get_sup_name(Name) ->
    Name.

%% Supervisor progress report gets generated from here:
%%
%% https://github.com/erlang/otp/blob/b5e045c8c3bbeb6ad6f66e38cf7140c045890d00/
%% lib/stdlib/src/supervisor_bridge.erl#L90

noisy_progress_reports_inner(
  #{msg := {report, #{label := {supervisor, progress}} = Report}} = Log,
  Action) ->

    #{report := ReportProps} = Report,
    ProcName = get_sup_name(proplists:get_value(supervisor, ReportProps)),

    case lists:member(ProcName, noisy_supervisors()) of
        true ->
            perform_action(Action, Log);
        false ->
            ignore
    end;
noisy_progress_reports_inner(_Log, _Action) ->
    ignore.

-spec noisy_progress_reports(Log :: logger:log_event(), Action :: log | stop) ->
          logger:filter_return().
noisy_progress_reports(Log, Action) when Action =:= log; Action =:= stop ->
    noisy_progress_reports_inner(Log, Action);
noisy_progress_reports(Log, Action) ->
    erlang:error(badarg, {Log, Action}).

set_error_logger_handler() ->
    logger:add_handler(
      ?ERROR_LOGGER, ?MODULE,
      #{level => info,
        filter_default => log,
        filters => [{remote_gl, {fun logger_filters:remote_gl/2, stop}},
                    {stop_noisy_progress_reports,
                     {fun noisy_progress_reports/2, stop}}]}).

set_noisy_progress_reports_handler() ->
    logger:add_handler(
      ?TRACE_LOGGER, ?MODULE,
      #{level => info,
        filter_default => stop,
        filters => [{log_noisy_progress_reports,
                     {fun noisy_progress_reports/2, log}}]}).

%% Removes logger handler Id, as left behind by a previous incarnation of this
%% process, for init/1 to add back. If the handler is ours, logger calls our
%% removing_handler/1 for it, which casts {removing_handler, Id} to us; drop
%% that cast here, since init/1 puts the handler back anyway. logger commits
%% the removal, and replies to us, only after removing_handler/1 has returned,
%% so the cast is in our mailbox by now. (Strictly, Erlang only orders the
%% messages of each sender, and these are from two different processes;
%% should the cast ever turn up later, all it costs is a log message.)
%% Any other {removing_handler, Id} cast here is about a removal that has
%% already been committed too, so init/1 undoes that one as well.
remove_handler_in_init(Id) ->
    _ = logger:remove_handler(Id),
    flush({'$gen_cast', {removing_handler, Id}}).

set_logger_handler(?ERROR_LOGGER) ->
    set_error_logger_handler();
set_logger_handler(?TRACE_LOGGER) ->
    set_noisy_progress_reports_handler().

schedule_periodic_handler_check() ->
    erlang:send_after(?HANDLER_PERIODIC_CHECK_INTERVAL, self(),
                      periodic_check_logger_handlers).

%% Cancels TRef, the timer that sends us Msg, if there is one, and drops any
%% Msg that is already in our mailbox: sent by that timer before we could
%% cancel it, or by somebody else.
cancel_timer(undefined, Msg) ->
    flush(Msg);
cancel_timer(TRef, Msg) ->
    erlang:cancel_timer(TRef),
    flush(Msg).

flush(Msg) ->
    receive
        Msg ->
            flush(Msg)
    after
        0 ->
            ok
    end.

%% Adds back those of our logger handlers that are gone. Only looks at whether
%% the handler's config is there, which is also all logger:add_handler/3
%% looks at.
%%
%% Never removes a handler: logger's removals of different handlers aren't
%% safe against each other (each one writes back the handler list as it was
%% when the removal was requested), so removing one of ours while somebody
%% else removes the other could leave logger's handler list corrupted.
ensure_logger_handlers() ->
    lists:foreach(fun ensure_logger_handler/1, [?ERROR_LOGGER, ?TRACE_LOGGER]).

ensure_logger_handler(Logger) ->
    case logger:get_handler_config(Logger) of
        {ok, _} ->
            ok;
        {error, {not_found, Logger}} ->
            ale:error(?ALE_LOGGER, "~p has been removed. Setting it up again.",
                      [Logger]),
            case set_logger_handler(Logger) of
                ok ->
                    ok;
                Error ->
                    %% say, somebody else added it in the meantime; we'll
                    %% look again on the next check
                    ale:error(?ALE_LOGGER, "Failed to set up ~p again: ~p",
                              [Logger, Error])
            end
    end.

compile(#state{compile_frozen = Frozen,
               loggers=Loggers} = State,
        #logger{name=LoggerName} = Logger) ->

    case Frozen of
        false ->
            just_compile_logger(State, Logger);
        _ ->
            ok
    end,

    %% for init/1 to start it again after a restart
    true = ets:insert(?CONFIG_TABLE, {{logger, LoggerName}, Logger}),
    NewLoggers = dict:store(LoggerName, Logger, Loggers),
    State#state{loggers=NewLoggers}.

%% Leaves out the logger's sinks that aren't running: those of
%% get_failed_sinks/1, which failed to start again, after a restart or from
%% restart_sink/3. The logger still lists them, and is compiled again, to put
%% them back, once they are running (see do_start_sink/6 and start_sinks/2).
%% No other sink it lists can be not running: a sink is only added to a logger
%% while it is running, and once it has started, it stays in ?CONFIG_TABLE.
just_compile_logger(#state{sinks=SinkMetas} = State,
                    #logger{name=LoggerName,
                            loglevel=LogLevel,
                            formatter=Formatter,
                            sinks=Sinks} = _Logger) ->
    SinksList =
        dict:fold(
          fun (SinkName,
               #sink{name=SinkName, loglevel=SinkLogLevel},
               Acc) ->
                  case dict:find(SinkName, SinkMetas) of
                      {ok, SinkMeta} ->
                          SinkId = ale_utils:sink_id(SinkName),
                          [{SinkName, SinkId, SinkLogLevel, SinkMeta} | Acc];
                      error ->
                          true = is_failed_sink(SinkName, State),
                          Acc
                  end
          end, [], Sinks),

    ok = ale_codegen:load_logger(LoggerName, LogLevel, Formatter, SinksList).

is_valid_loglevel(LogLevel) ->
    lists:member(LogLevel, ?LOGLEVELS).

-compile({inline, [call_logger_impl/3]}).
call_logger_impl(LoggerName, F, Args) ->
    Module = ale_codegen:logger_impl(LoggerName),
    try
        erlang:apply(Module, F, Args)
    catch
        error:undef ->
            throw(unknown_logger)
    end.

-ifdef(TEST).
generate_log({report, {ReportType, ProcType, ProcName}}) ->
    ProcName1 =
        case is_atom(ProcName) of
            true ->
                %% Generate a dummy pid.
                {erlang:list_to_pid("<0.255.0>"), ProcName};
            false ->
                ProcName
        end,
    #{msg => {report, #{label => {ProcType, ReportType},
                        report => [{ProcType, ProcName1}]}}};
generate_log({string, String}) ->
    #{msg => {string, String}}.

noisy_progress_reports_test__({Log, Action, Result}) ->
    ?assertEqual(Result, noisy_progress_reports(Log, Action)).

noisy_progress_reports_test_() ->
    TestArgs = [%% ignore reports.
                {generate_log(
                   {report, {ReportType, ProcType, ProcName}}), Action, ignore}
                || ReportType <- [progress, not_progress],
                   ProcType <- [supervisor, not_supervisor],
                   ProcName <- [alice, {local, bob}, {global, charlie}],
                   Action <- [log, stop]] ++
                %% Perform correct action on a report.
                [begin
                     Log = generate_log(
                             {report,
                              {progress, supervisor, tls_dyn_connection_sup}}),
                     case Action of
                         stop ->
                             {Log, stop, stop};
                         log ->
                             {Log, log, Log}
                     end
                 end || Action <- [log, stop]] ++
                %% ignore non-reports.
                [{generate_log({string, <<"There once was a ship ...">>}),
                  Action, ignore} || Action <- [log, stop]] ++
                [{garbage, log, ignore},
                 {garbage, stop, ignore}],

    Test = fun ({Log, Action, _Result} = Args) ->
                   {lists:flatten(
                      io_lib:format("Log: ~p, Action: ~p", [Log, Action])),
                    fun () ->
                            noisy_progress_reports_test__(Args)
                    end}
           end,

    {foreach,
     fun() -> ok end,
     [Test(TestArg) || TestArg <- TestArgs]}.

noisy_progress_reports_invalid_action_test() ->
    ?assertException(
       error, badarg,
       noisy_progress_reports(
         generate_log({report, {progress, foo, bar}}), invalid_action)).
-endif.

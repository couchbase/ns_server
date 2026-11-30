%% @author Couchbase <info@couchbase.com>
%% @copyright 2026-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.

%% Like ale_test_sink, but synchronous: its meta has no async, so the loggers
%% that log to it call it rather than cast to it. It counts the messages it is
%% called with, as logs, and those it is cast, as cast_logs, for ale_tests to
%% tell how a logger is compiled to log to it.
-module(ale_test_sync_sink).

-behaviour(gen_server).

-export([start_link/2, meta/0]).

-export([init/1, handle_call/3, handle_cast/2]).

start_link(Name, Behaviour) ->
    gen_server:start_link({local, Name}, ?MODULE, Behaviour, []).

meta() ->
    [{type, preformatted},
     {encryption_supported, true}].

init(Behaviour) ->
    ale_test_sink:init(Behaviour).

handle_call({log, _Msg}, _From, State) ->
    count(logs),
    {reply, ok, State};
handle_call(Request, From, State) ->
    ale_test_sink:handle_call(Request, From, State).

handle_cast({log, _Msg}, State) ->
    count(cast_logs),
    {noreply, State}.

count(Key) ->
    put(Key, case get(Key) of
                 undefined ->
                     1;
                 N ->
                     N + 1
             end).

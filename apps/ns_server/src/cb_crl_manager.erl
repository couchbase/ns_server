%% @author Couchbase <info@couchbase.com>
%% @copyright 2026-Present Couchbase, Inc.
%%
%% Use of this software is governed by the Business Source License included in
%% the file licenses/BSL-Couchbase.txt.  As of the Change Date specified in that
%% file, in accordance with the Business Source License, use of this software
%% will be governed by the Apache License, Version 2.0, included in the file
%% licenses/APL2.txt.
%%
-module(cb_crl_manager).

-behaviour(gen_server).

-include("ns_common.hrl").
-include_lib("public_key/include/public_key.hrl").

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").
-endif.

%% public API
-export([start_link/0,
         get_config/0,
         set_config/1,
         sync/0,
         reload/0,
         get_status/1,
         get_push_config/0,
         crl_expiration_warning_days/0,
         crl_warning_validity_fraction/0,
         upload_crl_file/2,
         delete_crl_file/1,
         get_crl_files_metadata/0,
         sync_uploaded_files/0,
         read_uploaded_crl_file/1,
         get_crl_number/1]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-define(SERVER, ?MODULE).
-define(CHRONICLE_KEY, crl_settings).
-define(CRL_FILES_KEY, crl_files).
-define(DEFAULT_POLL_INTERVAL_MS, 60000).
-define(DEFAULT_URL_POLL_INTERVAL_MS, 3600000).
-define(DEFAULT_CRL_EXPIRATION_WARNING_DAYS, 3).
-define(DEFAULT_CRL_WARNING_VALIDITY_FRACTION, 4).
-define(RELOAD_TIMEOUT, ?get_timeout(reload_timeout, 60000)).
-define(STATUS_TIMEOUT, ?get_timeout(status_timeout, 60000)).
-define(SYNC_TIMEOUT, ?get_timeout(sync_timeout, 60000)).
-define(GET_PUSH_CONFIG_TIMEOUT, ?get_timeout(get_push_config_timeout, 60000)).
-define(DOWNLOAD_TIMEOUT_MS, ?get_timeout(download_timeout_ms, 30000)).
-define(RECONCILE_RETRY_INTERVAL_MS, ?get_param(retry_interval_ms, 60000)).
-define(URL_FETCH_TIMEOUT_MS, ?get_timeout(url_fetch_timeout_ms, 30000)).
-define(URL_RETRY_INTERVAL_MS, ?get_param(url_retry_interval_ms, 60000)).
%% Removing a URL deletes the CRL loaded from it, so nothing is left to compare
%% the next download with (see check_url_crl/3).
-define(URL_CRL_RESET_HINT,
        "If this is expected, remove the URL from the CRL settings and add "
        "it back").

%% CRL and CRL-entry extensions that may be marked critical.  RFC 5280 §5.2
%% says a CRL carrying a critical extension the application cannot process must
%% not be used at all, so this list has to be exactly the set OTP knows how to
%% process: pubkey_crl:verify_extensions/1 (lib/public_key/src/pubkey_crl.erl).
%% Accepting anything beyond it would let a CRL through that OTP then quietly
%% mishandles - it clears its valid_ext flag but pubkey_crl:crl_status/2 still
%% reports a listed certificate as revoked (see MB-73085).
-define(RECOGNIZED_CRITICAL_CRL_EXTS,
        [?'id-ce-authorityKeyIdentifier',
         ?'id-ce-issuerAltName',
         ?'id-ce-cRLNumber',
         ?'id-ce-certificateIssuer',
         ?'id-ce-deltaCRLIndicator',
         ?'id-ce-issuingDistributionPoint',
         ?'id-ce-freshestCRL']).

%% Per-entry result produced by cb_crl_manager for every CRL block found in a
%% file (a PEM may contain multiple CertificateList entries).
-record(entry_result, {
    result :: ok | {error, term()},
    issuer :: public_key:issuer_name(),
    this_update :: calendar:datetime() | undefined,
    next_update :: calendar:datetime() | undefined,
    der :: binary(),
    crl_number :: non_neg_integer() | undefined
}).
%% Per-entry crl load result (transient — see cb_crl.hrl).
-type entry_result() :: #entry_result{}.

%% Per-load-directory-file reload state (see cb_crl.hrl).  Keyed by the full
%% load-directory path (not the base name) so that files sharing a base name
%% across different directories cannot be confused.  The config/crls copy uses
%% the file's base name.
-record(crl_reload_status, {
    mtime :: file:date_time() | undefined, %% mtime of the load-dir file at last
                                           %% attempt, when load from file
    etag :: binary() | undefined, %% etag from the most recent successull URL
                                  %% fetch
    result :: loaded | failed | not_attempted,
    %% When the last attempt happened; undefined when there was nothing to
    %% attempt, in which case 'errors' says why.
    time :: calendar:datetime() | undefined,
    errors :: [binary()] %% human-readable strings
}).

-type reload_status() :: #crl_reload_status{}.
-type file_state()    :: #{AbsolutePath :: string() => reload_status()}.

%% Map of CRL files keyed by base name; value is the SHA-256 hex digest.
%% Used for both loaded_locally (config/crls/local/) and uploaded (config/crls/).
-type active_files() :: #{BaseName :: string() => binary()}.

%% Status vocabulary reported by get_status/1 and reload/0.  Serialised by
%% menelaus_web_crl:status_to_json/1 and reload_result_to_json/1, which have one
%% clause per value below; an atom outside these types falls through their
%% catch-all clause and leaks a raw Erlang term into the REST response.
%% Per-entry and per-file statuses share one vocabulary on purpose, so a healthy
%% entry and a healthy file both report 'active'.
-type entry_status()  :: active | expired | not_yet_valid | untrusted | invalid.
-type file_status()   :: entry_status() | not_loaded.
-type reload_result() :: loaded | failed | not_attempted | uploaded
                       | not_yet_synced | checksum_mismatch.

%% Where the file we are using came from.  Serialised by
%% menelaus_web_crl:file_source_to_json/1.
-type file_source()   :: local_dir | uploaded | generated | url.

%% Per-entry breakdown of the CRL copy we currently use, as built by
%% entry_to_map/1.  Part of the module interface: one of these per entry is
%% carried in the 'entries' field of crl_file_status().
-type crl_entry() :: #{issuer      := binary(),
                       status      := entry_status(),
                       this_update := calendar:datetime() | undefined,
                       next_update := calendar:datetime() | undefined,
                       checksum    := binary(),
                       crl_number  := non_neg_integer() | undefined,
                       %% Which set of trusted CAs 'status' was decided
                       %% against, so that a cached entry can say for itself
                       %% whether it still holds.  Every path that caches an
                       %% entry verifies it, so this is always set.
                       cas_version := integer(),
                       %% What this node makes of the CRL as of this read,
                       %% rather than anything the cache holds: whether it is
                       %% near its nextUpdate.  Answered here because with
                       %% clocks out of step, another node's reading of our
                       %% nextUpdate would be wrong.
                       expires_soon := boolean()}.

%% What the cache holds: a crl_entry() short of the one answer that only means
%% anything at the moment of asking, which status_fun/2 adds on every read.
%% Not exported - crl_entry() is the shape anything outside this module sees.
-type cached_crl_entry() ::
        #{issuer      := binary(),
          status      := entry_status(),
          this_update := calendar:datetime() | undefined,
          next_update := calendar:datetime() | undefined,
          checksum    := binary(),
          crl_number  := non_neg_integer() | undefined,
          cas_version := integer()}.

%% Outcome of the most recent (re)load attempt for one file.  'time' is
%% 'undefined' when no attempt has been recorded yet.
-type last_reload() :: #{result := reload_result(),
                         time   := calendar:datetime() | undefined,
                         errors := [binary()]}.

%% One element of the list returned by get_status/1 and reload/0 (see the
%% comments on those functions).  Plain maps only, so it is RPC-safe.
-type crl_file_status() :: #{filename    := binary(),
                             source      := file_source(),
                             status      := file_status(),
                             entries     := [crl_entry()],
                             last_reload := last_reload()}.

%% How the last look at the configured poll directory itself went, as opposed
%% to the files found in it.
%%   readable   — we listed it.
%%   not_found  — it does not exist (yet).  Not a failure: the default poll
%%                directory (data/inbox/crls) does not exist until an admin
%%                creates it, so this is the normal state of a cluster that
%%                does not use one.
%%   unreadable — it exists but could not be listed; 'errors' says why.
%% Serialised by menelaus_web_crl:dir_status_to_json/1.
-type dir_status() :: readable | not_found | unreadable.

%% The last scan of the poll directory, as built by dir_report/3: which
%% directory was scanned, how it went, when we looked, and — for 'unreadable' —
%% why it failed.  Plain map, so it is RPC-safe.
-type dir_report() :: #{directory := binary(),
                        status    := dir_status(),
                        last_scan := calendar:datetime(),
                        errors    := [binary()]}.

%% What get_status/1 and reload/0 return: the per-file statuses, and separately
%% the state of the poll directory itself ('undefined' when none is
%% configured).
-type crl_status() :: #{files          := [crl_file_status()],
                        poll_directory := dir_report() | undefined}.

-export_type([entry_status/0, file_status/0, reload_result/0, file_source/0,
              crl_entry/0, last_reload/0, crl_file_status/0, dir_status/0,
              dir_report/0, crl_status/0]).

-record(state, {
    poll_directory   :: undefined | file:filename_all(),
    poll_interval_ms :: pos_integer(),
    poll_timer       :: reference() | undefined,
    %% Outcome of the most recent (re)load attempt per load-directory file.
    file_state       :: file_state(),
    %% How the last look at the poll directory itself went; 'undefined' only
    %% when no poll directory is configured.  The directory belongs to no
    %% single file, so we capture it in the overall state.
    dir_report       :: undefined | dir_report(),
    %% Poll-based files held in config/crls/local/ (base name => checksum).
    loaded_locally   :: active_files(),
    %% Files placed in config/crls/ via the upload REST API.
    %% (base name => content checksum)
    uploaded         :: active_files(),
    %% OOTB CRL(s) auto-generated by the cluster, held in config/crls/generated/
    %% (base name => content checksum).  Sourced from the ootb_crl chronicle key.
    generated        :: active_files(),
    %% Outcome of the most recent load of the generated CRL, keyed by base name.
    %% Kept apart from 'generated' because build_file_versions/1 (and hence the
    %% CRL version) is derived from the checksum maps: a timestamp in there
    %% would bump the version on every reload.
    generated_file_state :: #{BaseName :: string() => reload_status()},
    %% Timer ref for retrying failed uploaded-file downloads.
    retry_timer      :: reference() | undefined,
    %% URL-based CRL files (config/crls/url/).
    %% Keys are the configured URLs; values are the per-URL fetch status
    %% (undefined = not yet attempted).
    url_file_state       :: #{binary() =>
                               reload_status() | undefined},
    %% URL-fetched files held in config/crls/url/ (base name => checksum).
    loaded_from_urls     :: active_files(),
    url_poll_interval_ms :: pos_integer(),
    url_poll_timer       :: reference() | undefined,
    %% Snapshot of the last-applied configuration (as returned by get_config/0),
    %% taken by apply_config/2.  Together with the loaded-file maps above it feeds
    %% crl_config_version/1 (which otherwise only reads the trusted CAs live).
    config                   :: map() | undefined,
    %% The CRL version last published to cb_crl_cache / CRL consumers.  Used to
    %% detect a real change (vs a no-op reconcile) before notifying.
    crl_version              :: integer() | undefined
}).

%%%===================================================================
%%% Public API
%%%===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%% Returns the configuration map currently stored in chronicle (or the
%% default if unset / feature disabled).
-spec get_config() -> map().
get_config() ->
    case chronicle_compat:get(?CHRONICLE_KEY, #{default => undefined}) of
        undefined -> default_config();
        Cfg when is_map(Cfg) -> merge_default(Cfg)
    end.

-spec set_config(map()) -> ok | {error, term()}.
set_config(NewCfg0) ->
    Fun =
        fun (Snapshot) ->
                CurrentRaw =
                    case maps:find(?CHRONICLE_KEY, Snapshot) of
                        {ok, {Cfg, _Rev}} -> Cfg;
                        error -> #{}
                    end,
                MergedPPS =
                    maps:merge(
                      maps:get(policy_per_scope, CurrentRaw, #{}),
                      maps:get(policy_per_scope, NewCfg0, #{})),
                Merged0 = maps:merge(CurrentRaw, NewCfg0),
                NewCfg = merge_default(
                           Merged0#{policy_per_scope => MergedPPS}),
                case enables_node_to_node_without_crl(NewCfg0, Snapshot) of
                    true -> {abort, {error, no_ootb_crl}};
                    false -> {commit, [{set, ?CHRONICLE_KEY, NewCfg}]}
                end
        end,
    %% On quorum loss chronicle raises a bare exit:timeout, and on too many
    %% conflicting updates it returns {error, exceeded_retries}.
    try chronicle_kv:transaction(kv, [?CHRONICLE_KEY, ootb_crl], Fun, #{}) of
        {ok, _} -> ok;
        {error, Err} -> {error, Err}
    catch
        exit:timeout -> {error, no_quorum}
    end.

%% Certificates the cluster issues itself are checked against the CRL its own
%% CA signs, and they are always checked under the node_to_node scope (see
%% cb_crl:effective_scope/2), so that scope cannot be enabled without the OOTB
%% CRL.  A CA older than cRLSign cannot sign one; regenerating the cluster CA
%% is the way out.  Only the requested change is looked at, so disabling a
%% scope stays possible whatever the current state is.
enables_node_to_node_without_crl(NewCfg, Snapshot) ->
    PPS = maps:get(policy_per_scope, NewCfg, #{}),
    case maps:get(node_to_node, PPS, disabled) of
        disabled ->
            false;
        _ ->
            case maps:find(ootb_crl, Snapshot) of
                {ok, {CRL, _Rev}} when is_binary(CRL) -> false;
                _ -> true
            end
    end.

%% Wait for any pending config changes to be fully applied.
%% Call this after set_config/1 to ensure subsequent requests see the new
%% settings.
-spec sync() -> ok.
sync() ->
    chronicle_compat_events:sync(),
    gen_server:call(?SERVER, sync, ?SYNC_TIMEOUT).

%% Merge a partial config with defaults.  Performs a deep merge for
%% policy_per_scope so that missing scopes get their default values.
-spec merge_default(map()) -> map().
merge_default(Cfg) ->
    Default = default_config(),
    Merged = maps:merge(Default, Cfg),
    DefaultPPS = maps:get(policy_per_scope, Default),
    CfgPPS = maps:get(policy_per_scope, Cfg, #{}),
    Merged#{policy_per_scope => maps:merge(DefaultPPS, CfgPPS)}.

%% Trigger an immediate, unconditional reload of all CRL files from the
%% configured directory (ignoring mtime-based caching).  Each file is loaded
%% independently and atomically (whole file or nothing): a file is only loaded
%% if it can be read, decoded, and every entry in it is valid.  A file that
%% fails to load never overwrites or removes a previously loaded good copy.
%%
%% Returns the same crl_status() as get_status/1 (see below).
-spec reload() -> crl_status().
reload() ->
    gen_server:call(?SERVER, reload, ?RELOAD_TIMEOUT).

%% Return the current CRL status for this node as a crl_status() map:
%%
%%   files          => [crl_file_status()] — one per known CRL file, describing
%%                     both what we are currently *using* and the outcome of
%%                     the last reload attempt:
%%                       status      => file_status() — state of the
%%                                      config/crls copy we currently use,
%%                                      freshly re-verified at query time.
%%                       entries     => [crl_entry()] — per-entry breakdown of
%%                                      that active copy; lets callers see
%%                                      which entry is expired/untrusted.  An
%%                                      entry's status uses the same vocabulary
%%                                      as the file-level status above.
%%                       last_reload => last_reload()
%%                     Empty when no source is configured or no files exist.
%%   poll_directory => dir_report() — how the last scan of the poll directory
%%                     itself went, in its own vocabulary; 'undefined' when no
%%                     poll directory is configured.
%% Recalculate=true decodes every cached CRL and verifies it against the
%% trusted CAs as they are now: the live view the diagnostics endpoint wants.
%% Recalculate=false answers from what was cached when each CRL was last
%% verified, which is cheap enough to poll (see menelaus_web_alerts_srv).  The
%% cached answer is not stale: a change to the trusted CAs re-verifies it, and
%% the validity window is re-applied on every read.
-spec get_status(Recalculate :: boolean()) -> crl_status().
get_status(Recalculate) ->
    gen_server:call(?SERVER, {get_status, Recalculate}, ?STATUS_TIMEOUT).

%% Number of days before a CRL's nextUpdate at which the "expires soon" alert
%% starts firing. Settable via POST /settings/alerts/limits (crlExpirationDays).
%% The window actually applied to each CRL is capped at a fraction of that
%% CRL's own validity period, so CRLs re-issued more often than this window
%% (e.g. daily delta CRLs) alert only when their replacement is overdue
-spec crl_expiration_warning_days() -> pos_integer().
crl_expiration_warning_days() ->
    ns_config:read_key_fast({crl, expiration_warning_days},
                            ?DEFAULT_CRL_EXPIRATION_WARNING_DAYS).

%% The "expires soon" warning window applied to a single CRL is capped at
%% 1/crl_warning_validity_fraction of that CRL's own validity period, so CRLs
%% re-issued more often than crl_expiration_warning_days (e.g. daily delta
%% CRLs) alert only when their replacement is overdue.  Settable via POST
%% /settings/alerts/limits (crlWarningValidityFraction); 0 disables the cap so
%% the configured warning window applies as is.
-spec crl_warning_validity_fraction() -> non_neg_integer().
crl_warning_validity_fraction() ->
    ns_config:read_key_fast({crl, warning_validity_fraction},
                            ?DEFAULT_CRL_WARNING_VALIDITY_FRACTION).

%% Return CRL config data for pushing to memcached and cbauth.
%%
%% Returns a map with:
%%   policy_per_scope => [{crl_scope(), crl_policy()}] — all scopes with their
%%                       policies
%%   files            => binary() — crls file paths to be used by services
%%   version          => integer() -> version of crl configuration
%%
%% This function is the single source of truth for CRL push config. Both
%% memcached_config_mgr and menelaus_cbauth call it.
-spec get_push_config() ->
    #{policy_per_scope => [{crl_scope(), crl_policy()}],
      files => [binary()],
      check_intermediate_certs => boolean(),
      version => integer()}.
get_push_config() ->
    gen_server:call(?SERVER, get_push_config, ?GET_PUSH_CONFIG_TIMEOUT).

%% Upload a CRL file to the cluster.  Validates the file, writes it to
%% config/crls on this node, updates ns_config and chronicle, then
%% synchronously requests other nodes to pull the new file.
-spec upload_crl_file(string(), binary()) -> ok | {error, term()}.
upload_crl_file(Filename, Binary) ->
    ?log_debug("CRL upload request: ~p (~b bytes)", [Filename, byte_size(Binary)]),
    case gen_server:call(?SERVER, {upload_crl_file, Filename, Binary},
                         60000) of
        ok ->
            ?log_debug("CRL upload done: ~p", [Filename]),
            sync_with_active_nodes();
        Error ->
            ?log_debug("CRL upload failed: ~p: ~p", [Filename, Error]),
            Error
    end.

%% Remove an uploaded CRL file from the whole cluster.
-spec delete_crl_file(string()) -> ok | {error, term()}.
delete_crl_file(Filename) ->
    ?log_debug("CRL delete request: ~p", [Filename]),
    case gen_server:call(?SERVER, {delete_crl_file, Filename}, 60000) of
        ok ->
            ?log_debug("CRL delete done: ~p", [Filename]),
            sync_with_active_nodes();
        Error ->
            ?log_debug("CRL delete failed: ~p: ~p", [Filename, Error]),
            Error
    end.

%% Return the current chronicle crl_files map (no gen_server round-trip).
%% Format: #{FilenameBin => #{checksum, upload_timestamp, entries => [...]}}
-spec get_crl_files_metadata() -> #{binary() => map()}.
get_crl_files_metadata() ->
    get_crl_files_metadata(local).

-spec get_crl_files_metadata(local | quorum) -> #{binary() => map()}.
get_crl_files_metadata(RC) ->
    case chronicle_kv:get(kv, ?CRL_FILES_KEY, #{read_consistency => RC}) of
        {ok, {Res, _}} -> Res;
        {error, not_found} -> #{}
    end.

%% Called via RPC from the uploading node after it has written chronicle.
%% Syncs chronicle events and triggers reconciliation on this node.
-spec sync_uploaded_files() -> ok.
sync_uploaded_files() ->
    ns_config_rep:synchronize_local(),
    chronicle_compat_events:sync(),
    gen_server:call(?SERVER, sync_uploaded_files, 60000).

%% Called via RPC by nodes that need to download a CRL file from this node.
-spec read_uploaded_crl_file(string()) ->
    {ok, {compressed, binary()}} | {error, term()}.
read_uploaded_crl_file(Filename) ->
    FilePath = filename:join([crls_dir(), Filename]),
    case file:read_file(FilePath) of
        {ok, B} -> {ok, {compressed, zlib:compress(B)}};
        {error, _} = Error -> Error
    end.

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

init([]) ->
    Self = self(),
    chronicle_compat_events:subscribe(
      fun (?CHRONICLE_KEY)          -> Self ! config_changed;
          (ca_certificates)         -> Self ! config_changed;
          (ootb_crl)                -> Self ! ootb_crl_changed;
          (?CRL_FILES_KEY)          -> Self ! crl_files_changed;
          (_)                       -> ok
      end),
    %% download_from_nodes/3 reads who holds a file from ns_config, which
    %% replicates separately from the chronicle key that asks for it - and
    %% later, since ns_config_rep only pulls once ns_node_disco reports the
    %% node.  So retry when a node says what it holds, not when it merely
    %% becomes reachable.
    ns_pubsub:subscribe_link(
      ns_config_events,
      fun ({{node, N, crl_files}, _}) when N =/= node() ->
              Self ! crl_holders_changed;
          (_) ->
              ok
      end),
    create_load_counters(),
    Cfg = get_config(),
    %% One trusted-CA snapshot for the whole init: the CRL-loading functions and
    %% the version calculation must agree on the same set (see
    %% maybe_notify_crl_consumers/2).
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    %% Crash on startup if we cannot create the directories we depend on.
    ok = ensure_dir(crls_dir()),
    ok = ensure_dir(local_crls_dir()),
    ok = ensure_dir(url_crls_dir()),
    ok = ensure_dir(generated_crls_dir()),
    %% Seed the cache from every storage directory so revocation checking
    %% is ready before any fetches happen.
    LoadedLocally0  = populate_cache_from_dir(local_crls_dir(), TrustedCAs),
    Uploaded0       = populate_cache_from_dir(crls_dir(), TrustedCAs),
    LoadedFromUrls0 = populate_cache_from_dir(url_crls_dir(), TrustedCAs),
    Generated0      = populate_cache_from_dir(generated_crls_dir(), TrustedCAs),
    ChronicleFiles0 = get_crl_files_metadata(),
    State0 = #state{poll_directory       = undefined,
                    poll_interval_ms     = ?DEFAULT_POLL_INTERVAL_MS,
                    poll_timer           = undefined,
                    file_state           = #{},
                    dir_report           = undefined,
                    url_file_state       = #{},
                    loaded_locally       = LoadedLocally0,
                    uploaded             = Uploaded0,
                    generated            = Generated0,
                    generated_file_state = #{},
                    loaded_from_urls     = LoadedFromUrls0,
                    retry_timer          = undefined,
                    url_poll_interval_ms = ?DEFAULT_URL_POLL_INTERVAL_MS,
                    url_poll_timer       = undefined,
                    config               = #{},
                    crl_version          = undefined},
    %% apply_config handles poll_directory and policy changes.
    %% reconcile_url_files (called from apply_config) adds configured URLs,
    %% fetches them using conditional GET, and reads ETags lazily from the
    %% .etag sidecar files on first access.
    State1 = apply_config(Cfg, TrustedCAs, State0),
    %% Reconcile: remove local uploaded files no longer in chronicle
    %% (deleted while this node was down) and download any files that
    %% are in chronicle but missing or stale locally.
    State2 = reconcile_uploaded_files(ChronicleFiles0, TrustedCAs, State1),
    %% Make chronicle authoritative for the generated OOTB CRL on disk + in the
    %% cache.  The CRL itself is created elsewhere: transactionally with the CA
    %% in ns_server_cert:generate_cluster_CA/2 for fresh clusters, and by
    %% ns_server_cert:chronicle_upgrade_to_85/1 for upgraded ones.  There
    %% may be no CRL at all - a CA older than cRLSign cannot sign one.
    %% Not forced: populate_cache_from_dir/2 above seeded the checksum but no
    %% load status, so this still loads (and re-verifies the on-disk copy).
    State3 = reconcile_generated_crl(false, TrustedCAs, State2),
    %% Remove cache entries not in any of the active sets.
    ok = purge_stale_cache_entries(State3#state.loaded_locally,
                                   State3#state.uploaded,
                                   State3#state.generated,
                                   State3#state.loaded_from_urls),
    %% Publish the CRL version now that CRL data and policies are loaded, so the
    %% verdict cache has a clean baseline to validate against.  Same publish
    %% path as the change handlers: on first boot the consumers are not up yet,
    %% so the notify is a safe no-op (both notify helpers are guarded); on a
    %% manager restart it re-syncs them.
    State4 = maybe_notify_crl_consumers(TrustedCAs, State3),
    {ok, schedule_poll_dir_timer(schedule_url_timer(State4))}.

handle_call(reload, _From, #state{url_file_state = UrlsState} = State) ->
    Dir = State#state.poll_directory,
    ?log_debug("CRL manual reload start: dir=~p, urls=~b",
               [Dir, maps:size(State#state.url_file_state)]),
    ?flush(poll_directory),
    ?flush(poll_urls),
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    State1 = scan_directory(Dir, true, TrustedCAs, State),
    State2 = reconcile_url_files(maps:keys(UrlsState), true, TrustedCAs, State1),
    %% Forced, so that a manual reload refreshes every source and restores the
    %% generated CRL if its file was removed or damaged behind our back.
    State3 = reconcile_generated_crl(true, TrustedCAs, State2),
    State4 = maybe_notify_crl_consumers(TrustedCAs, State3),
    ?log_debug("CRL manual reload done: ~b locally, ~b from URLs",
               [maps:size(State4#state.loaded_locally),
                maps:size(State4#state.loaded_from_urls)]),
    {reply, build_status_map(TrustedCAs, true, State4),
     schedule_poll_dir_timer(schedule_url_timer(State4))};

handle_call({get_status, Recalculate}, _From, State) ->
    {reply, build_status_map(ns_server_cert:trusted_CAs(der), Recalculate,
                             State), State};

handle_call(sync, _From, State) ->
    {reply, ok, State};

handle_call(get_push_config, _From, #state{config = Config,
                                           crl_version = CrlVersion} = State) ->
    PolicyPerScope = maps:get(policy_per_scope, Config, #{}),
    CheckInterm = maps:get(check_intermediate_certs, Config, false),
    FileVersions = build_file_versions(State),
    Files = [F || {F, _} <- FileVersions],
    Result = #{policy_per_scope => maps:to_list(PolicyPerScope),
               files => Files,
               version => CrlVersion,
               check_intermediate_certs => CheckInterm},
    {reply, Result, State};

handle_call({upload_crl_file, Filename, Binary}, _From, State) ->
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    %% Counted here rather than deeper down so that every way an upload can
    %% fail the admin - a bad CRL, but also a lost quorum or a failed write -
    %% is one failed load attempt.
    case do_upload_crl_file(Filename, Binary, TrustedCAs, State) of
        {ok, NewState} ->
            notify_load(success),
            NewState2 = maybe_notify_crl_consumers(TrustedCAs, NewState),
            {reply, ok, NewState2};
        {error, _} = Err ->
            notify_load(failed),
            {reply, Err, State}
    end;

handle_call({delete_crl_file, Filename}, _From, State) ->
    case do_delete_crl_file(Filename, State) of
        {ok, NewState} ->
            NewState2 = maybe_notify_crl_consumers(
                          ns_server_cert:trusted_CAs(der), NewState),
            {reply, ok, NewState2};
        {error, _} = Err ->
            {reply, Err, State}
    end;

handle_call(sync_uploaded_files, _From, State) ->
    ChronicleFiles = get_crl_files_metadata(quorum),
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    NewState = reconcile_uploaded_files(ChronicleFiles, TrustedCAs, State),
    NewState2 = maybe_notify_crl_consumers(TrustedCAs, NewState),
    {reply, ok, NewState2};

handle_call(Req, _From, State) ->
    ?log_error("Received unknown call: ~p", [Req]),
    {reply, {error, unknown_request}, State}.

handle_cast(Msg, State) ->
    ?log_error("Received unknown cast: ~p", [Msg]),
    {noreply, State}.

handle_info(config_changed, State) ->
    Cfg = get_config(),
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    State1 = apply_config(Cfg, TrustedCAs, State),
    State2 = maybe_notify_crl_consumers(TrustedCAs, State1),
    {noreply, schedule_poll_dir_timer(schedule_url_timer(State2))};

handle_info(ootb_crl_changed, State) ->
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    %% The OOTB CRL (ootb_crl chronicle key) changed: it is written
    %% transactionally with root_cert_and_pkey on CA generation, and during
    %% node addition via the engage payload.  Reconcile it to disk + cache.
    NewState = reconcile_generated_crl(false, TrustedCAs, State),
    NewState2 = maybe_notify_crl_consumers(TrustedCAs, NewState),
    {noreply, NewState2};

handle_info(crl_files_changed, State) ->
    {noreply, do_reconcile_uploaded(State)};

handle_info(retry_reconcile, State) ->
    ?log_debug("CRL uploaded-file reconcile retry", []),
    ?flush(retry_reconcile),
    %% The timer has fired, so let the reconcile arm the next one.
    {noreply, do_reconcile_uploaded(State#state{retry_timer = undefined})};

%% Only a reconcile that still owes us a download cares who holds what.
handle_info(crl_holders_changed, #state{retry_timer = Ref} = State)
  when Ref =/= undefined ->
    ?flush(crl_holders_changed),
    ?log_debug("CRL uploaded-file reconcile retry, holders changed", []),
    {noreply, do_reconcile_uploaded(State)};

handle_info(crl_holders_changed, State) ->
    ?flush(crl_holders_changed),
    {noreply, State};

handle_info(poll_directory, #state{poll_directory = Dir} = State) ->
    ?flush(poll_directory),
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    State1 = scan_directory(Dir, false, TrustedCAs, State),
    State2 = maybe_notify_crl_consumers(TrustedCAs, State1),
    {noreply, schedule_poll_dir_timer(State2)};

handle_info(poll_urls, #state{url_file_state = URLsState} = State) ->
    ?flush(poll_urls),
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    State1 = reconcile_url_files(maps:keys(URLsState), false, TrustedCAs, State),
    State2 = maybe_notify_crl_consumers(TrustedCAs, State1),
    {noreply, schedule_url_timer(State2)};

handle_info(Msg, State) ->
    ?log_error("Received unknown info: ~p", [Msg]),
    {noreply, State}.

terminate(_Reason, _State) -> ok.

code_change(_, State, _) -> {ok, State}.

%%%===================================================================
%%% Internal helpers — uploaded file management
%%%===================================================================

%% Reconcile against the current chronicle metadata and republish the result.
-spec do_reconcile_uploaded(#state{}) -> #state{}.
do_reconcile_uploaded(State) ->
    ChronicleFiles = get_crl_files_metadata(),
    TrustedCAs = ns_server_cert:trusted_CAs(der),
    NewState = reconcile_uploaded_files(ChronicleFiles, TrustedCAs, State),
    maybe_notify_crl_consumers(TrustedCAs, NewState).

%% Reconcile local config/crls against the chronicle crl_files list.
%%   - Files in chronicle but missing / stale locally → download.
%%   - Files tracked as uploaded locally but absent from chronicle → remove.
%%
%% Schedules (or cancels) the retry timer internally based on whether
%% any downloads failed.
-spec reconcile_uploaded_files(#{binary() => map()}, [binary()], #state{}) ->
          #state{}.
reconcile_uploaded_files(ChronicleFiles, TrustedCAs, State) ->
    %% Build string-keyed map filename -> expected checksum from chronicle.
    WantedMap = maps:fold(
                  fun (NameBin, #{checksum := C}, Acc) ->
                        maps:put(binary_to_list(NameBin), C, Acc)
                  end, #{}, ChronicleFiles),
    ?log_debug("CRL reconcile: ~b file(s) in chronicle, ~b held locally",
               [maps:size(WantedMap),
                maps:size(State#state.uploaded)]),
    %% Step 1: ensure every wanted file is present with correct checksum.
    %% Use the in-memory uploaded map as the source of truth for what
    %% this node already has — no disk read needed when it matches.
    OldUploaded = State#state.uploaded,
    {NewUploaded, HasPending} =
        maps:fold(
          fun (Name, Checksum, {Acc, Pending}) ->
              case maybe_update_uploaded_file(Name, Checksum, OldUploaded,
                                              TrustedCAs) of
                  ok  -> {maps:put(Name, Checksum, Acc), Pending};
                  {error, _} ->
                      %% Keep the copy we already hold.  A stale CRL is still
                      %% usable revocation data, while forgetting it here
                      %% evicts it from the cache (purge_stale_cache_entries/4
                      %% on the boot path) and, under a 'require' policy, fails
                      %% every handshake - including the node-to-node ones the
                      %% download needs.  Keeping the local checksum leaves
                      %% pending set, so the retry still replaces it.
                      case maps:find(Name, OldUploaded) of
                          {ok, Local} -> {maps:put(Name, Local, Acc), true};
                          error -> {Acc, true}
                      end
              end
          end, {#{}, false}, WantedMap),
    %% Step 2: remove files that are no longer in chronicle.
    maps:foreach(
      fun (Name, _) ->
              case maps:is_key(Name, WantedMap) of
                  true  -> ok;
                  false ->
                      ?log_info(
                         "Removing uploaded CRL file no longer in "
                         "chronicle: ~p", [Name]),
                      remove_uploaded_file_locally(Name)
              end
      end, OldUploaded),
    ?log_debug("CRL reconcile done: ~b file(s) held, pending=~p",
               [maps:size(NewUploaded), HasPending]),
    NewState = State#state{uploaded = NewUploaded},
    case HasPending of
        true  -> schedule_reconcile_retry(NewState);
        false -> cancel_reconcile_retry(NewState)
    end.

%% Check whether an uploaded file is already present with the expected checksum,
%% and if not, download it from another node and install it locally.
maybe_update_uploaded_file(Name, ExpectedChecksum, CurrentlyLoadedMap,
                           TrustedCAs) ->
    case maps:get(Name, CurrentlyLoadedMap, undefined) of
        ExpectedChecksum ->
            ok;
        _ ->
            maybe
                {ok, Binary} ?= download_missing_file(Name, ExpectedChecksum),
                %% Verified again here rather than taken on the uploading
                %% node's word: the answer is recorded against the trusted CAs
                %% this node can see, which is what its own status reads are
                %% compared with.
                {ok, Entries} ?= decode_and_verify_crl(Binary, TrustedCAs,
                                                       true),
                ok ?= write_uploaded_file_locally(
                        Name, Binary, Entries,
                        trusted_cas_version(TrustedCAs)),
                notify_load(success),
                ?log_debug("CRL ~p: installed from remote node", [Name]),
                ok
            else
                {error, not_found_on_any_node} ->
                    %% Not logging error because it may happen during normal
                    %% operation.  Not counted as a failed load either: the
                    %% file is still on its way and the retry timer brings us
                    %% back here every minute until it arrives.
                    {error, not_found_on_any_node};
                {error, Reason} ->
                    notify_load(failed),
                    ?log_error("Failed to update CRL ~p: ~p", [Name, Reason]),
                    {error, Reason}
            end
    end.

%% Download a CRL file from another active cluster node.
%% Syncs ns_config first, then iterates a shuffled list of active
%% (currently reachable) nodes looking for one that has the file with
%% the expected checksum.
-spec download_missing_file(string(), binary()) ->
          {ok, binary()} | {error, term()}.
download_missing_file(Filename, ExpectedChecksum) ->
    ns_config:sync(),
    FilenameBin = list_to_binary(Filename),
    Nodes = misc:shuffle(ns_node_disco:nodes_actual_other()),
    ?log_debug("CRL ~p: downloading, ~b candidate node(s)",
               [Filename, length(Nodes)]),
    download_from_nodes(Nodes, FilenameBin, ExpectedChecksum).

-spec download_from_nodes([node()], binary(), binary()) ->
          {ok, binary()} | {error, term()}.
download_from_nodes([], FilenameBin, _Checksum) ->
    ?log_debug("CRL ~p: no node has the file yet", [FilenameBin]),
    {error, not_found_on_any_node};
download_from_nodes([Node | Rest], FilenameBin, ExpectedChecksum) ->
    NodeFiles = ns_config:read_key_fast(
                  {node, Node, crl_files}, []),
    case lists:keyfind(FilenameBin, 1, NodeFiles) of
        {FilenameBin, ExpectedChecksum} ->
            Filename = binary_to_list(FilenameBin),
            ?log_debug("CRL ~p: trying node ~p", [Filename, Node]),
            maybe
                {ok, MaybeCompressed} ?=
                    rpc:call(Node, cb_crl_manager, read_uploaded_crl_file,
                             [Filename], ?DOWNLOAD_TIMEOUT_MS),
                {ok, Binary} ?=
                    case MaybeCompressed of
                        {compressed, B} ->
                            try zlib:uncompress(B) of
                                UB -> {ok, UB}
                            catch
                                _:E -> {error, {uncompress_error, E}}
                            end;
                        %% Support uncompressed just in case future
                        %% versions decide to stop compressing files
                        {uncompressed, B} -> {ok, B};
                        _ -> {error, unexpected_response}
                    end,
                case file_checksum(Binary) of
                    ExpectedChecksum ->
                        ?log_debug("CRL ~p: downloaded from ~p (~b bytes)",
                                   [Filename, Node, byte_size(Binary)]),
                        {ok, Binary};
                    Got ->
                        ?log_warning("CRL ~p downloaded from ~p: checksum "
                                     "mismatch (got ~p expected ~p)",
                                    [Filename, Node, Got, ExpectedChecksum]),
                        download_from_nodes(
                            Rest, FilenameBin, ExpectedChecksum)
                end
            else
                {badrpc, Reason} ->
                    ?log_warning("CRL ~p: RPC to ~p failed: ~p",
                                 [Filename, Node, Reason]),
                    download_from_nodes(Rest, FilenameBin, ExpectedChecksum);
                {error, Err} ->
                    ?log_warning("CRL ~p: read from ~p failed: ~p",
                                 [Filename, Node, Err]),
                    download_from_nodes(Rest, FilenameBin, ExpectedChecksum)
            end;
        _ ->
            ?log_debug("CRL ~p: node ~p does not have the file",
                       [FilenameBin, Node]),
            download_from_nodes(Rest, FilenameBin, ExpectedChecksum)
    end.

%% Execute the upload logic inside the gen_server.
-spec do_upload_crl_file(string(), binary(), [binary()], #state{}) ->
          {ok, #state{}} | {error, term()}.
do_upload_crl_file(Filename, Binary, TrustedCAs, State) ->
    TS = calendar:universal_time(),
    AllowExpired = ?get_param(allow_expired_crls, false),
    case decode_and_verify_crl(Binary, TrustedCAs, AllowExpired) of
        {error, Reason} ->
            ?log_debug("CRL ~p: decode failed: ~p", [Filename, Reason]),
            {error, Reason};
        {ok, Results} ->
            ?log_debug("CRL ~p: decoded ~b entries",
                       [Filename, length(Results)]),
            Bad = [R || #entry_result{result = Res} = R <- Results, Res =/= ok],
            case Bad of
                [_ | _] ->
                    ?log_debug("CRL ~p: ~b invalid entr(y/ies)",
                               [Filename, length(Bad)]),
                    {error, {invalid_entries,
                             [entry_error_text(R) || R <- Bad]}};
                [] ->
                    ?log_debug("CRL ~p: ~b entr(y/ies) valid, uploading",
                               [Filename, length(Results)]),
                    add_uploaded_file(Filename, Binary, TS, Results,
                                      trusted_cas_version(TrustedCAs), State)
            end
    end.

%% Perform the disk write, ns_config update, and chronicle transaction
%% for a validated upload.
-spec add_uploaded_file(string(), binary(), calendar:datetime(),
                        [entry_result()], integer(), #state{}) ->
          {ok, #state{}} | {error, term()}.
add_uploaded_file(Filename, Binary, TS, EntryResults, CasVersion, State) ->
    Checksum = file_checksum(Binary),
    FilenameBin = list_to_binary(Filename),
    EntryMetas = [#{issuer => iolist_to_binary(ns_server_cert:format_name(
                                                 R#entry_result.issuer)),
                    this_update => R#entry_result.this_update,
                    next_update => R#entry_result.next_update,
                    crl_number  => R#entry_result.crl_number}
                  || R <- EntryResults],
    FileInfo = #{checksum => Checksum,
                 upload_timestamp => TS,
                 entries => EntryMetas},
    %% We can't write files to disk until after the chronicle transaction
    %% succeeds, because if the transaction fails, we won't be able to recover
    %% the file that we (maybe) overwrote.
    try chronicle_kv:txn(
          kv,
          fun (Txn) ->
              CurrMap = case chronicle_kv:txn_get(?CRL_FILES_KEY, Txn) of
                            {ok, {M, _}}       -> M;
                            {error, not_found} -> #{}
                        end,
              {commit, [{set, ?CRL_FILES_KEY,
                         maps:put(FilenameBin, FileInfo, CurrMap)}],
               maps:find(FilenameBin, CurrMap)}
          end) of
        {ok, _, Prev} ->
            case write_uploaded_file_locally(Filename, Binary, EntryResults,
                                             CasVersion) of
                ok ->
                    ?log_debug("CRL ~p: uploaded and written locally",
                               [Filename]),
                    NewUploaded = maps:put(Filename, Checksum,
                                           State#state.uploaded),
                    {ok, State#state{uploaded = NewUploaded}};
                {error, Reason} ->
                    ?log_error("CRL ~p: uploaded but failed to write locally: "
                               "~p", [Filename, Reason]),
                    %% The bytes are saved nowhere, so undo the chronicle half
                    %% of the upload.  A file we replaced must be put back:
                    %% every node still holds it, and clearing the key instead
                    %% makes them all delete it (reconcile_uploaded_files/2).
                    rollback_uploaded_file(Filename, FileInfo, Prev),
                    {error, Reason}
            end;
        {error, exceeded_retries} ->
            ?log_error("CRL ~p: upload failed, chronicle transaction "
                       "exceeded retries", [Filename]),
            {error, exceeded_retries}
    catch
        exit:timeout -> {error, no_quorum}
    end.

%% Undo the chronicle entry written by an upload whose bytes never reached
%% disk: restore what the upload replaced, or drop the entry if the name was
%% new.  Leaves the key alone if another upload or delete already replaced our
%% entry, so we never undo somebody else's write.
-spec rollback_uploaded_file(string(), map(), {ok, map()} | error) -> ok.
rollback_uploaded_file(Filename, FileInfo, Prev) ->
    FilenameBin = list_to_binary(Filename),
    case Prev of
        %% Only a name that was new here can have local leftovers; on a replace
        %% the file on disk is still the one chronicle is about to name again.
        error -> catch remove_uploaded_file_locally(Filename);
        {ok, _} -> ok
    end,
    try chronicle_kv:txn(
          kv,
          fun (Txn) ->
              CurrMap = case chronicle_kv:txn_get(?CRL_FILES_KEY, Txn) of
                            {ok, {M, _}}       -> M;
                            {error, not_found} -> #{}
                        end,
              case maps:find(FilenameBin, CurrMap) of
                  {ok, FileInfo} ->
                      NewMap = case Prev of
                                   {ok, PrevInfo} ->
                                       maps:put(FilenameBin, PrevInfo,
                                                CurrMap);
                                   error ->
                                       maps:remove(FilenameBin, CurrMap)
                               end,
                      {commit, [{set, ?CRL_FILES_KEY, NewMap}]};
                  _ ->
                      {abort, superseded}
              end
          end) of
        {ok, _} ->
            ?log_debug("CRL ~p: rolled back chronicle entry", [FilenameBin]),
            ok;
        superseded ->
            ?log_debug("CRL ~p: rollback skipped, entry already replaced",
                       [FilenameBin]),
            ok;
        {error, Reason} ->
            ?log_error("CRL ~p: failed to roll back chronicle entry: ~p. "
                       "Chronicle names a file no node holds.",
                       [FilenameBin, Reason]),
            ok
    catch
        exit:timeout ->
            ?log_error("CRL ~p: timed out rolling back chronicle entry. "
                       "Chronicle names a file no node holds.",
                       [FilenameBin]),
            ok
    end.

%% Puts the file on disk and updates the metadata in ns_config, so that other
%% nodes can find and download it.
write_uploaded_file_locally(Filename, Binary, VerifiedEntries, CasVersion) ->
    maybe
        {ok, Checksum} ?= add_to_cache(upload, Filename, Binary,
                                       VerifiedEntries, CasVersion),
        %% Update ns_config node advertisement key.
        OldNodeFiles = ns_config:read_key_fast({node, node(), crl_files}, []),
        FilenameBin = list_to_binary(Filename),
        NewNodeFiles = lists:keystore(FilenameBin, 1, OldNodeFiles,
                                      {FilenameBin, Checksum}),
        ns_config:set({node, node(), crl_files}, NewNodeFiles),
        ok
    end.

remove_uploaded_file_locally(Filename) when is_list(Filename) ->
    FilenameBin = list_to_binary(Filename),
    %% Remove from ns_config node advertisement key.
    OldNodeFiles = ns_config:read_key_fast({node, node(), crl_files}, []),
    NewNodeFiles = lists:keydelete(FilenameBin, 1, OldNodeFiles),
    ns_config:set({node, node(), crl_files}, NewNodeFiles),
    %% Remove local file and cache entry.
    remove_from_cache(upload, Filename).

%% Execute the delete logic inside the gen_server.
-spec do_delete_crl_file(string(), #state{}) ->
          {ok, #state{}} | {error, term()}.
do_delete_crl_file(Filename, State) ->
    FilenameBin = list_to_binary(Filename),
    case maps:is_key(FilenameBin, get_crl_files_metadata()) of
        false ->
            ?log_debug("CRL delete ~p: not found in chronicle",
                       [Filename]),
            {error, not_found};
        true ->
            ?log_debug("CRL delete ~p: removing from chronicle, "
                       "ns_config, and disk", [Filename]),
            %% Remove from chronicle.
            try chronicle_kv:txn(
                  kv,
                  fun (Txn) ->
                      CurrMap = case chronicle_kv:txn_get(
                                       ?CRL_FILES_KEY, Txn) of
                                    {ok, {M, _}}       -> M;
                                    {error, not_found} -> #{}
                                end,
                      {commit, [{set, ?CRL_FILES_KEY,
                                 maps:remove(FilenameBin, CurrMap)}]}
                  end) of
                {ok, _} ->
                    NewUploaded =
                        %% Don't remove the file from "uploaded" list
                        %% if we could not delete it from disk
                        %% This way we will retry deleting it later
                        case remove_uploaded_file_locally(Filename) of
                            ok -> maps:remove(Filename, State#state.uploaded);
                            {error, _} -> State#state.uploaded
                        end,
                    {ok, State#state{uploaded = NewUploaded}};
                {error, exceeded_retries} ->
                    ?log_error("CRL delete ~p: chronicle transaction "
                               "exceeded retries", [Filename]),
                    {error, exceeded_retries}
            catch
                exit:timeout -> {error, no_quorum}
            end
    end.

%% Request sync_uploaded_files/0 on every currently active node.
%% Errors are logged but do not fail the calling operation — the
%% chronicle subscription on each remote node will reconcile eventually.
-spec sync_with_active_nodes() -> ok.
sync_with_active_nodes() ->
    ns_config_rep:ensure_config_pushed(),
    Nodes = ns_node_disco:nodes_actual_other(),
    ?log_debug("CRL sync: notifying ~b active node(s)", [length(Nodes)]),
    Timeout = 30000,
    misc:parallel_map(
      fun (N) ->
              case rpc:call(N, cb_crl_manager,
                            sync_uploaded_files, [], Timeout) of
                  ok ->
                      ?log_debug("CRL sync: node ~p done", [N]);
                  Err ->
                      ?log_warning(
                         "CRL file sync to node ~p failed: ~p",
                         [N, Err])
              end
      end, Nodes, Timeout + 1000),
    ok.

%% Keep an already armed timer rather than restarting it, so the reconciles
%% driven by holder changes cannot keep pushing the periodic retry out.
-spec schedule_reconcile_retry(#state{}) -> #state{}.
schedule_reconcile_retry(#state{retry_timer = Ref} = State)
  when Ref =/= undefined ->
    State;
schedule_reconcile_retry(State) ->
    Ref = erlang:send_after(?RECONCILE_RETRY_INTERVAL_MS, self(),
                            retry_reconcile),
    State#state{retry_timer = Ref}.

-spec cancel_reconcile_retry(#state{}) -> #state{}.
cancel_reconcile_retry(#state{retry_timer = undefined} = State) ->
    State;
cancel_reconcile_retry(#state{retry_timer = Ref} = State) ->
    catch erlang:cancel_timer(Ref),
    State#state{retry_timer = undefined}.

%%%===================================================================
%%% Internal helpers
%%%===================================================================

-spec get_crl_number(#'CertificateList'{}) ->
          non_neg_integer() | undefined.
get_crl_number(#'CertificateList'{tbsCertList = TBS}) ->
    Exts = case TBS#'TBSCertList'.crlExtensions of
               asn1_NOVALUE -> [];
               E            -> E
           end,
    case pubkey_cert:select_extension(?'id-ce-cRLNumber', Exts) of
        undefined ->
            undefined;
        #'Extension'{extnValue = V} ->
            try public_key:der_decode('CRLNumber', iolist_to_binary(V))
            catch _:_ -> undefined end
    end.

%% Recompute the CRL version from the (final) State and, when it differs from
%% the last published one, publish it (to cb_crl_cache and State) and notify the
%% CRL consumers.  Called at the end of every configuration-change handler, after
%% the CRL data/policy writes to cb_crl_cache, so the version is observed only
%% once the data behind it is in place.  A no-op reconcile leaves the version
%% unchanged and thus notifies no one and does not disturb cached verdicts;
%% a real change produces a new version that both revalidates the verdict cache
%% and prompts consumers to re-pull (spec 6.8).  Returns the updated State.
%%
%% TrustedCAs is passed in (not read here) so that the version reflects exactly
%% the CA set the handler used for its CRL-loading work; reading it here would
%% risk hashing a different snapshot than the data was validated against.
-spec maybe_notify_crl_consumers([binary()], #state{}) -> #state{}.
maybe_notify_crl_consumers(TrustedCAs, State) ->
    NewVersion = crl_config_version(TrustedCAs, State),
    case NewVersion =:= State#state.crl_version of
        true ->
            State;
        false ->
            %% Record the version in cb_crl_cache (so the verdict cache,
            %% cb_crl_status_cache, validates its entries against it) and in
            %% State, then prompt consumers to re-pull.
            cb_crl_cache:set_crl_version(NewVersion),
            notify_crl_consumers(),
            State#state{crl_version = NewVersion}
    end.

%% The CRL "version": an order-independent hash of everything that can change a
%% revocation verdict — the 'hashed' config keys (see crl_config_key_classes/0),
%% the loaded CRL files (path + checksum), and the trusted CAs.  Returned to CRL
%% consumers via get_push_config.
-spec crl_config_version([binary()], #state{}) -> integer().
crl_config_version(TrustedCAs, #state{config = Config} = State) ->
    HashedConfig = [{Key, maps:get(Key, Config)}
                    || {Key, hashed} <- crl_config_key_classes()],
    FileVersions = build_file_versions(State),
    erlang:phash2({lists:sort(HashedConfig),
                   lists:sort(FileVersions),
                   lists:sort(TrustedCAs)}).

%% Notify memcached and cbauth that CRL data has changed.
%% Called after config changes, manual reload, and poll when files changed.
%% The alert server is not told: it re-reads every node's status on each check.
-spec notify_crl_consumers() -> ok.
notify_crl_consumers() ->
    memcached_config_mgr:trigger_tls_config_push(),
    menelaus_cbauth:notify_crl_change(),
    ok.

%% Every key added here must also be classified in crl_config_key_classes/0
%% (enforced by crl_config_key_classes_complete_test/0).
-spec default_config() -> map().
default_config() ->
    #{poll_directory => default_local_crl_source_dir(),
      policy_per_scope =>
          #{client_auth => disabled,
            node_to_node => disabled},
      poll_interval_ms => ?DEFAULT_POLL_INTERVAL_MS,
      check_intermediate_certs => false,
      crl_urls => [],
      url_poll_interval_ms => ?DEFAULT_URL_POLL_INTERVAL_MS}.

%% Classifies each config key by its effect on the CRL version:
%%   hashed      — verdict-relevant; folded into crl_config_version/2.
%%   via_files   — verdict-relevant, but already captured via
%%                 build_file_versions/1 (hashing it too would double-count).
%%   operational — no verdict impact (e.g. poll cadence).
%% Prefer 'hashed' when unsure: a spurious version bump is safer than serving a
%% stale revocation verdict.
-spec crl_config_key_classes() -> [{atom(), hashed | via_files | operational}].
crl_config_key_classes() ->
    [{policy_per_scope,         hashed},
     {check_intermediate_certs, hashed},
     {crl_urls,                 via_files},
     {poll_directory,           via_files},
     {poll_interval_ms,         operational},
     {url_poll_interval_ms,     operational}].

%% Apply a new configuration to State without creating a window where the
%% cache is empty and without the race where a non-disabled policy is
%% visible in ETS before the corresponding CRL data has been loaded.
%%
%% The function executes three strictly-ordered phases:
%%
%%   Phase 1 — Disable first.
%%     Write 'disabled' to ETS for every scope whose new policy is
%%     'disabled'.  Any concurrent verify_fun call for that scope will
%%     now pass through immediately, so it is safe to modify the cache.
%%
%%   Phase 2 — Load CRL data.
%%     Insert / update / remove CRL files according to the new poll dir.
%%     Three poll dir transitions are handled:
%%       poll dir unchanged  — only interval/policy changed; cache untouched,
%%                             unless there is nothing configured for the
%%                             files this node holds to have come from
%%       _ → undefined       — poll dir removed; bulk-remove all CRL records
%%       _ → Dir             — new or changed directory; scan_directory adds
%%                             new files before removing old ones so the cache
%%                             is never empty during the transition
%%
%%   Phase 3 — Enable last.
%%     Write non-disabled policies to ETS only after Phase 2 completes.
%%     Any verify_fun call that now sees a non-disabled policy is guaranteed
%%     to find its CRLs in the cache.
-spec apply_config(map(), [binary()], #state{}) -> #state{}.
apply_config(Cfg, TrustedCAs, #state{poll_directory = OldPollDir,
                                     url_file_state = OldUrlsState} = State) ->
    NewPollDir     = maps:get(poll_directory, Cfg),
    NewInterval    = maps:get(poll_interval_ms, Cfg),
    NewPolicies    = maps:get(policy_per_scope, Cfg),
    CheckInterm    = maps:get(check_intermediate_certs, Cfg, false),
    NewUrls        = maps:get(crl_urls, Cfg, []),
    NewUrlInterval = maps:get(url_poll_interval_ms, Cfg),
    State1 = State#state{poll_directory       = NewPollDir,
                         poll_interval_ms     = NewInterval,
                         url_poll_interval_ms = NewUrlInterval,
                         %% Snapshot the applied config for crl_config_version/1.
                         config               = Cfg},

    %% Phase 1: disable scopes whose new policy is 'disabled'.
    %% Also disable intermediate-cert checking here when the new value is
    %% false, so no check runs against a partially-updated cache.
    maps:foreach(
      fun (Scope, disabled) ->
              cb_crl_cache:set_policy(Scope, disabled);
          (_Scope, _Policy) ->
              ok
      end, NewPolicies),
    case CheckInterm of
        false -> cb_crl_cache:set_check_intermediate_certs(false);
        true  -> ok
    end,

    %% Phase 2a: update poll-directory CRL data.
    %% Both transitions below are decided by comparing the new configuration
    %% with this state, and a state built for boot says nothing is configured
    %% whatever config/crls/local holds.  A poll directory cleared while this
    %% node was down is then a change to nothing it can see, so what is loaded
    %% has a say too: files with no configured directory left to have come
    %% from are removed by the same path that removes them on a running node.
    LoadedLocally = State1#state.loaded_locally,
    State2 =
        case {OldPollDir, NewPollDir} of
            {Same, Same} when Same =/= undefined;
                              map_size(LoadedLocally) =:= 0 ->
                %% Poll dir unchanged; cache already up-to-date.
                State1;
            {_, undefined} ->
                ?log_info(
                   "CRL source cleared; removing ~p poll-based CRL file(s)",
                   [maps:size(State1#state.loaded_locally)]),
                scan_directory(undefined, false, TrustedCAs, State1);
            {undefined, Dir} ->
                ?log_info("CRL poll directory set to ~p", [Dir]),
                scan_directory(Dir, false, TrustedCAs, State1);
            {OldDir, Dir} ->
                ?log_info("CRL poll directory changed from ~p to ~p",
                          [OldDir, Dir]),
                scan_directory(Dir, true, TrustedCAs, State1)
        end,

    %% Phase 2b: update URL-based CRL data.
    %% reconcile_url_files removes stale URLs from cache and disk, adds
    %% newly configured ones, then fetches all using conditional GET
    %% (ETag-based, so unchanged CRLs are not re-downloaded).
    %% The URL list has the same blind spot as the poll directory above: at
    %% boot it is compared against an empty url_file_state whatever
    %% config/crls/url holds, so URLs removed while this node was down leave
    %% files that no comparison of the two lists can notice.
    Fetched = State2#state.loaded_from_urls,
    State3 = case lists:sort(NewUrls) /= lists:sort(maps:keys(OldUrlsState))
                 orelse (NewUrls =:= [] andalso map_size(Fetched) > 0) of
                 %% Something has changed, or there are files left with no
                 %% URL to have come from:
                 true -> reconcile_url_files(NewUrls, false, TrustedCAs, State2);
                 %% Nothing changed:
                 false -> State2
             end,

    %% Phase 3: enable / update scopes whose new policy is not 'disabled'.
    %% CRL data is now in the cache, so the verify_fun will find what it
    %% needs as soon as it reads the new policy from ETS.
    %% Also enable intermediate-cert checking here, after CRL data is ready.
    maps:foreach(
      fun (_Scope, disabled) ->
              %% Already written in Phase 1; skip.
              ok;
          (Scope, Policy) ->
              cb_crl_cache:set_policy(Scope, Policy)
      end, NewPolicies),
    case CheckInterm of
        true  -> cb_crl_cache:set_check_intermediate_certs(true);
        false -> ok
    end,

    State3.

%% Schedule the next poll and return the updated state.
%% No timer is created when there is nothing to poll.
-spec schedule_poll_dir_timer(#state{}) -> #state{}.
schedule_poll_dir_timer(#state{poll_interval_ms = Ms, poll_directory = Dir,
                               loaded_locally = Loaded} = State) ->
    cancel_timer(State#state.poll_timer),
    ShouldStart =
        case Dir of
            %% Schedule a timer if we still have loaded files
            %% we should retry removing them
            undefined -> maps:size(Loaded) > 0;
            _ -> true
        end,
    Ref =
        case ShouldStart of
            true -> erlang:send_after(Ms, self(), poll_directory);
            false -> undefined
        end,
    State#state{poll_timer = Ref}.

-spec cancel_timer(reference() | undefined) -> ok.
cancel_timer(undefined) -> ok;
cancel_timer(Ref) ->
    erlang:cancel_timer(Ref),
    ok.

%% Schedule (or cancel) the URL poll timer.
-spec schedule_url_timer(#state{}) -> #state{}.
schedule_url_timer(#state{url_file_state = UrlFS} = State)
        when map_size(UrlFS) =:= 0 ->
    cancel_timer(State#state.url_poll_timer),
    State#state{url_poll_timer = undefined};
schedule_url_timer(#state{url_poll_interval_ms = Ms,
                          url_file_state = UrlFS} = State) ->
    cancel_timer(State#state.url_poll_timer),
    AnyFailed =
        maps:fold(
          fun (_, #crl_reload_status{result = failed}, _) -> true;
              (_, _, Acc) -> Acc
          end, false, UrlFS),
    Interval = case AnyFailed of
                   true -> min(?URL_RETRY_INTERVAL_MS, Ms);
                   false -> Ms
               end,
    Ref = erlang:send_after(Interval, self(), poll_urls),
    State#state{url_poll_timer = Ref}.

%% Reconcile URL-based CRL files against URLList (from configuration).
%%
%%   Removed URLs — cache entry and disk files (CRL + .etag sidecar) are
%%                  deleted; the URL is removed from url_file_state.
%%   All URLs     — fetched using conditional GET; the stored ETag is sent
%%                  as If-None-Match so unchanged CRLs produce a 304 and
%%                  require no re-download.
-spec reconcile_url_files([binary()], boolean(), [binary()], #state{}) ->
          #state{}.
reconcile_url_files(NewURLList, Force, TrustedCAs, State) ->
    NewUrlSet = sets:from_list(NewURLList),
    %% Remove files for URLs no longer in the configuration.
    ExpectedFilenamesSet = sets:from_list([url_filename(E) || E <- NewURLList]),
    NewLoaded = maps:filter(
                  fun (Filename, _Checksum) ->
                      case sets:is_element(Filename, ExpectedFilenamesSet) of
                          true -> true;
                          false ->
                              CrlPath = filename:join(url_crls_dir(), Filename),
                              case write_etag(CrlPath, undefined) of
                                  ok -> ok /= remove_from_cache(url, Filename);
                                  {error, _} -> true
                              end
                      end
                  end, State#state.loaded_from_urls),
    NewUrlFS = maps:filter(
                 fun (URL, _Status) -> sets:is_element(URL, NewUrlSet) end,
                 State#state.url_file_state),
    %% Download all URLs; ETags prevent redundant transfers.
    fetch_all_urls(NewURLList, Force, TrustedCAs,
                   State#state{loaded_from_urls = NewLoaded,
                               url_file_state = NewUrlFS}).

%% Scan the load directory, (re)loading each file independently into
%% config/crls and the cache, and reconciling files that have disappeared.
%%
%% Per-file rules (whole-file atomic):
%%   * A file is loaded only if it can be read, decoded, and EVERY entry in it
%%     is valid (signature trusted and within its validity window).
%%   * On success the file is copied verbatim (same bytes, same name) into
%%     config/crls and all its entries are inserted into cb_crl_cache.
%%   * On any failure (unreadable, undecodable, or any invalid entry) the
%%     previously loaded good copy — if any — is left untouched in both
%%     config/crls and the cache.  A load never makes things worse.
%%   * A file that has disappeared from the load directory is removed from
%%     config/crls and the cache.
%%
%% When ForceReload is true every present file is re-attempted regardless of
%% mtime (used by the manual-reload endpoint); otherwise files whose mtime is
%% unchanged are skipped.
%%
%% file_state is keyed by the full load-directory path (not the base name) so
%% that files sharing a base name across different directories are never
%% confused.  active is keyed by base name: it mirrors crls_dir(), which is a
%% flat, fixed directory, so there is no ambiguity there.
-spec scan_directory(file:filename_all() | undefined,
                     ForceReload :: boolean(), [binary()], #state{}) ->
          #state{}.
scan_directory(undefined, _ForceReload, _TrustedCAs, State) ->
    %% Poll directory is turned off, try to remove all poll based files
    NewLoaded =
        maps:filter(
        fun (Name, _) ->
                ok /= remove_from_cache(local, Name)
        end, State#state.loaded_locally),
    NewFS =
        maps:filter(
        fun (FilePath, _) ->
            maps:is_key(filename:basename(FilePath), NewLoaded)
        end, State#state.file_state),
    State#state{file_state = NewFS, loaded_locally = NewLoaded,
                dir_report = undefined};
scan_directory(DirBin, ForceReload, TrustedCAs, State)
  when is_binary(DirBin) ->
    scan_directory(binary_to_list(DirBin), ForceReload, TrustedCAs, State);
scan_directory(Dir, ForceReload, TrustedCAs, State) ->
    TS = calendar:universal_time(),
    maybe
        {ok, DiskNames, DirReport} ?=
            case file:list_dir(Dir) of
                {ok, Names} ->
                    %% Skip dotfiles; no extension filter — try to load
                    %% everything
                    {ok, [N || N <- Names, N =/= [], hd(N) =/= $.],
                     dir_report(Dir, TS, readable)};
                {error, enoent} ->
                    %% Not a failure: the default poll directory
                    %% (data/inbox/crls) does not exist until an admin creates
                    %% it, so an absent directory is the normal state of a
                    %% cluster that does not use one.  Reported as 'not_found'
                    %% so it is still visible.
                    {ok, [], dir_report(Dir, TS, not_found)};
                {error, Err} ->
                    {error, {list_dir_error, Err}}
            end,

        %% Pass 1: attempt to (re)load each file present in the load directory.
        %% file_state is keyed by full path; active by base name.
        UpdatedState =
            lists:foldl(
            fun (Name, StateAcc) ->
                FullPath = filename:join(Dir, Name),
                maybe_load_from_local_file(Name, FullPath, ForceReload, TS,
                                            TrustedCAs, StateAcc)
            end, State, DiskNames),

        %% Pass 2: reconcile files that have disappeared from the load
        %% directory. loaded_locally (base names): vanished file's local copy
        %% and cache entry are removed.  file_state (full paths): stale records
        %% are dropped.
        DiskNameSet = sets:from_list(DiskNames),
        DiskPaths = [filename:join(Dir, N) || N <- DiskNames],
        DiskPathSet = sets:from_list(DiskPaths),
        Loaded2 =
            maps:filter(
            fun (Name, _Checksum) ->
                    case sets:is_element(Name, DiskNameSet) of
                        true  -> true;
                        false -> ok /= remove_from_cache(local, Name)
                    end
            end, UpdatedState#state.loaded_locally),
        FS2 = maps:filter(fun (Path, _Status) ->
                                sets:is_element(Path, DiskPathSet)
                        end, UpdatedState#state.file_state),
        UpdatedState#state{file_state = FS2, loaded_locally = Loaded2,
                           dir_report = DirReport}
    else
        {error, {list_dir_error, Reason} = Error} ->
            %% No per-file failure can be reported for a directory we could
            %% not even list, so the scan itself counts as the failed attempt.
            notify_load(failed),
            ?log_error("Failed to list CRL directory ~p: ~p", [Dir, Reason]),
            %% Keep whatever was loaded before (a failed scan never makes
            %% things worse) but remember the failure, so that build_status_map
            %% can report it (MB-72969).
            State#state{dir_report = dir_report(Dir, TS, {unreadable, Error})}
    end.

%% Record how the last look at the poll directory itself went, for
%% build_status_map/2.  Three outcomes: we listed it, it does not exist (yet),
%% or we could not list it at all.  Only the last one is a failure — a
%% directory nobody has created yet is the normal state of a cluster that does
%% not use one, so it reports no error at all, just 'not_found'.
-spec dir_report(file:filename_all(), calendar:datetime(),
                 readable | not_found | {unreadable, term()}) -> dir_report().
dir_report(Dir, TS, {unreadable, Reason}) ->
    dir_report(Dir, TS, unreadable, format_load_errors(Reason));
dir_report(Dir, TS, Status) ->
    dir_report(Dir, TS, Status, []).

-spec dir_report(file:filename_all(), calendar:datetime(), dir_status(),
                 [binary()]) -> dir_report().
dir_report(Dir, TS, Status, Errors) ->
    #{directory => iolist_to_binary(Dir),
      status    => Status,
      last_scan => TS,
      errors    => Errors}.

%% Attempt to load a single file from the load directory if it has changed
maybe_load_from_local_file(Name, FilePath, ForceReload, TS, TrustedCAs,
                           #state{file_state = FS} = State) ->
    MTime = filelib:last_modified(FilePath),
    Now = calendar:local_time(), %% because last_modified returns local time
    case MTime == Now of %% same second
        true ->
            %% The file has changed less then a second ago, and since mtime is
            %% in seconds we should wait 1 second to make sure we load the most
            %% recent file.
            %% Possible race:
            %%   1. File is written at time 0 (mtime=0)
            %%   2. We read the mtime
            %%   3. We read the file
            %%   3. In parallel the file changes again at time 0
            %%      (mtime is still 0)
            %%   4. Poll timer fires at time 10 and we start scanning
            %%   5. We ignore new file because mtime in memory matches
            %%      the file's mtime
            timer:sleep(1000);
        false ->
            ok
    end,
    case maps:get(FilePath, FS, undefined) of
        #crl_reload_status{mtime = MTime} when not ForceReload ->
            %% mtime unchanged and reload not forced; skip
            State;
        _ ->
            load_from_local_file(Name, FilePath, MTime, TS, TrustedCAs, State)
    end.

%% Attempt to load a single file from the load directory
-spec load_from_local_file(Name         :: file:filename_all(),
                           Path         :: file:filename_all(),
                           FileMTime    :: file:date_time() | 0,
                           CurTS        :: calendar:datetime(),
                           TrustedCAs   :: [binary()],
                           State        :: #state{}) -> #state{}.
load_from_local_file(Name, Path, FileMTime, CurTS, TrustedCAs,
                     #state{file_state = FS,
                            loaded_locally = Loaded} = State) ->
    ?log_debug("CRL scan: loading file ~p", [Path]),
    maybe
        {ok, Binary} ?= case file:read_file(Path) of
                            {ok, Bin} -> {ok, Bin};
                            {error, Err} -> {error, {read_error, Err}}
                        end,
        AllowExpired = ?get_param(allow_expired_crls, false),
        {ok, Results} ?= decode_and_verify_crl(Binary, TrustedCAs,
                                               AllowExpired),
        Bad = [R || R <- Results, R#entry_result.result =/= ok],
        ok ?= case Bad of
                    [] -> ok;
                    _  -> {error, {bad_crl_entries, Bad}}
                end,
        {ok, Checksum} ?= add_to_cache(local, Name, Binary, Results,
                                       trusted_cas_version(TrustedCAs)),
        notify_load(success),
        Status = #crl_reload_status{mtime  = FileMTime,
                                    result = loaded,
                                    time   = CurTS,
                                    errors = []},
        State#state{file_state = maps:put(Path, Status, FS),
                    loaded_locally = maps:put(Name, Checksum, Loaded)}
    else
        {error, Reason} ->
            notify_load(failed),
            ErrorStrings = format_load_errors(Reason),
            ?log_warning("Failed to load CRLs from ~s:~n~s",
                         [Path, lists:join(<<"\n">>, ErrorStrings)]),
            BadStatus = #crl_reload_status{mtime  = FileMTime,
                                           result = failed,
                                           time   = CurTS,
                                           errors = ErrorStrings},
            State#state{file_state = maps:put(Path, BadStatus, FS)}
    end.

%% Copy a fully-valid file verbatim into config/crls and insert its entries
%% into the cache.
-spec add_to_cache(local | upload | url | generated, file:filename_all(),
                   binary(), [entry_result()], integer()) ->
          {ok, binary()} | {error, term()}.
add_to_cache(CacheType, Name, Binary, VerifiedEntries, CasVersion) ->
    Dir = case CacheType of
              local     -> local_crls_dir();
              upload    -> crls_dir();
              url       -> url_crls_dir();
              generated -> generated_crls_dir()
          end,
    FilePath = filename:join(Dir, Name),
    ?log_debug("Adding CRL file ~p to cache", [FilePath]),
    maybe
        ok ?= misc:atomic_write_file(FilePath, Binary),
        CacheEntries = [{E#entry_result.issuer, E#entry_result.der,
                         entry_to_map(E, CasVersion)}
                        || E <- VerifiedEntries],
        cb_crl_cache:insert_file(FilePath, CacheEntries),
        {ok, file_checksum(Binary)}
    else
        {error, Err} ->
            ?log_error("Failed to add CRL file ~p to cache: ~p",
                       [FilePath, Err]),
            {error, Err}
    end.

%% Remove a CRL copy and its cache entry.
%% For URL-fetched files the ETag sidecar is also removed.
-spec remove_from_cache(local | upload | url | generated,
                        file:filename_all()) ->
          ok | {error, term()}.
remove_from_cache(CacheType, Name) ->
    Dir = case CacheType of
              local     -> local_crls_dir();
              upload    -> crls_dir();
              url       -> url_crls_dir();
              generated -> generated_crls_dir()
          end,
    FullPath = filename:join(Dir, Name),
    case file:delete(FullPath) of
        ok ->
            cb_crl_cache:remove_file(FullPath),
            ?log_debug("Deleted CRL file: ~p", [FullPath]),
            ok;
        {error, enoent} ->
            cb_crl_cache:remove_file(FullPath),
            ?log_debug("CRL file already absent: ~p", [FullPath]),
            ok;
        {error, Reason} ->
            ?log_error("Failed to delete CRL file ~p: ~p",
                       [FullPath, Reason]),
            {error, Reason}
    end.

%% Report one crl_loads tick for a load attempt that has just finished.
%%
%% Only attempts that actually tried to load something are counted.  A poll
%% that loads nothing - an unchanged file, a 304, a peer that does not have
%% the file yet - is not an attempt, and counting it would report a steady
%% stream of loads on a cluster where nothing ever changes.
-spec notify_load(success | failed) -> ok.
notify_load(Status) ->
    ns_server_stats:notify_counter({<<"crl_loads">>, [{status, Status}]}).

%% Both outcomes are reported from the start, so that a cluster that has not
%% loaded a CRL yet says so with a zero rather than with no metric at all.
-spec create_load_counters() -> ok.
create_load_counters() ->
    lists:foreach(
      fun (Status) ->
              ns_server_stats:create_counter({<<"crl_loads">>,
                                              [{status, Status}]})
      end, [success, failed]).

%% Should return a list of errors
format_load_errors({read_error, Reason}) ->
    [misc:format_bin("Failed to read file. Reason: ~p", [Reason])];
format_load_errors({list_dir_error, Reason}) ->
    [misc:format_bin("Failed to list directory. Reason: ~p", [Reason])];
format_load_errors({decode_error, Reason}) ->
    ReasonStr = lists:join("; ", format_load_errors(Reason)),
    [misc:format_bin("Failed to decode file. Reason: ~s", [ReasonStr])];
format_load_errors({bad_crl_entries, BadEntries}) ->
    [entry_error_text(R) || R <- BadEntries];
format_load_errors({http_status, Code, undefined}) ->
    [misc:format_bin("HTTP ~p (missing body)", [Code])];
format_load_errors({http_status, Code, Body}) when is_binary(Body) ->
    [misc:format_bin("HTTP ~p ~s", [Code, misc:bin_part_near(Body, 0, 30)])];
format_load_errors({http_failed, Reason}) ->
    [misc:format_bin("HTTP Request failed: ~p", [Reason])];
format_load_errors({etag_save, Reason}) ->
    [misc:format_bin("Failed to save etag file: ~p", [Reason])];
format_load_errors({invalid_crl, _}) ->
    [<<"Invalid CRL">>];
format_load_errors({not_single_crl, N}) ->
    [misc:format_bin("Expected one CRL, got ~b", [N])];
format_load_errors({crl_changed, Cached, New}) ->
    [misc:format_bin("CRL issued by '~s' is not a later issue of the CRL in "
                     "use, issued by '~s': the issuer, the issuing "
                     "distribution point or the kind (full or delta) "
                     "differs. ~s",
                     [crl_issuer_text(New), crl_issuer_text(Cached),
                      ?URL_CRL_RESET_HINT])];
format_load_errors({older_crl, Cached, New}) ->
    [misc:format_bin("CRL issued by '~s' (~s) is older than the CRL in use "
                     "(~s). ~s",
                     [crl_issuer_text(New), crl_version_text(New),
                      crl_version_text(Cached), ?URL_CRL_RESET_HINT])];
format_load_errors(Other) ->
    [misc:format_bin("Unexpected error. Reason: ~p", [Other])].

%% Remove cache entries no longer in loaded_locally (config/crls/local/),
%% uploaded (config/crls/), or loaded_from_urls (config/crls/url/).
%% Cleans up stale entries left by a previous gen_server instance after
%% a crash during file deletion.
-spec purge_stale_cache_entries(active_files(), active_files(),
                                active_files(), active_files()) -> ok.
purge_stale_cache_entries(LoadedLocally, Uploaded, Generated, LoadedFromUrls) ->
    LocalCrlsDir     = local_crls_dir(),
    UploadedCrlsDir  = crls_dir(),
    GeneratedCrlsDir = generated_crls_dir(),
    UrlCrlsDir       = url_crls_dir(),
    ExpectedPaths =
        sets:from_list(
          [misc:normalize_path(filename:join(LocalCrlsDir, N))
           || N <- maps:keys(LoadedLocally)] ++
          [misc:normalize_path(filename:join(UploadedCrlsDir, N))
           || N <- maps:keys(Uploaded)] ++
          [misc:normalize_path(filename:join(GeneratedCrlsDir, N))
           || N <- maps:keys(Generated)] ++
          [misc:normalize_path(filename:join(UrlCrlsDir, N))
           || N <- maps:keys(LoadedFromUrls)]),
    lists:foreach(
      fun (CachedPath) ->
              case sets:is_element(misc:normalize_path(CachedPath),
                                   ExpectedPaths) of
                  true  -> ok;
                  false ->
                      ?log_info("Purging stale CRL cache entry: ~p",
                                [CachedPath]),
                      ok = cb_crl_cache:remove_file(CachedPath)
              end
      end, cb_crl_cache:get_all_file_paths()).

%%%===================================================================
%%% config/crls directory helpers
%%%===================================================================

%% config/crls/ — storage for REST-uploaded CRL files.
-spec crls_dir() -> file:filename_all().
crls_dir() ->
    filename:join(path_config:component_path(data, "config"), "crls").

%% config/crls/local/ — storage for poll-directory-scanned CRL files.
%% Keeping the two sources in separate subdirectories makes the origin
%% of every file unambiguous on startup.
-spec local_crls_dir() -> file:filename_all().
local_crls_dir() ->
    filename:join(crls_dir(), "local").

%% config/crls/url/ — storage for URL-fetched CRL files.
%% Each file is named by the SHA-256 hex digest of its source URL, making
%% the mapping deterministic and filesystem-safe.
-spec url_crls_dir() -> file:filename_all().
url_crls_dir() ->
    filename:join(crls_dir(), "url").

%% config/crls/generated/ — storage for the OOTB CRL auto-generated by the
%% cluster (issued by the self-generated CA).  Sourced from the ootb_crl
%% chronicle key, materialized here so memcached/cbauth can consume it like any
%% other CRL file.
-spec generated_crls_dir() -> file:filename_all().
generated_crls_dir() ->
    filename:join(crls_dir(), "generated").

%% Base name of the single generated OOTB CRL file.
-define(GENERATED_CRL_NAME, "ootb.crl").

%% Reported against the generated CRL when the cluster has none.  Says the same
%% thing as menelaus_web_crl:reply_no_ootb_crl/0 and ns_server_cert's warning,
%% shorter: this one shares a line with the rest of a file's status.
-define(NO_OOTB_CRL_ERROR,
        <<"The out-of-the-box CRL is missing. Check whether the cluster's own "
          "CA needs to be regenerated to issue one.">>).

%% Make chronicle's ootb_crl key authoritative for the generated CRL on disk and
%% in cb_crl_cache. When set, write/refresh the file and insert it; when absent,
%% remove any stale copy and report the slot as not attempted rather than
%% dropping it. The CRL is signed by the cluster's own CA, and is verified
%% against the trusted set like any other: being self-issued is not a reason to
%% take its usability on faith, and a status nobody checked is one nothing can
%% report.
%%
%% Unless ForceReload is set, content we already hold is not loaded again - the
%% chronicle checksum plays the role the file's mtime plays for the poll
%% directory (see maybe_load_from_local_file/6).
-spec reconcile_generated_crl(ForceReload :: boolean(), [binary()],
                              #state{}) -> #state{}.
reconcile_generated_crl(ForceReload, TrustedCAs,
                        #state{generated = Generated,
                               generated_file_state = GenFS} = State) ->
    case ns_server_cert:get_ootb_crl() of
        undefined ->
            maps:foreach(fun (Name, _) -> remove_from_cache(generated, Name) end,
                         Generated),
            %% Keep reporting the slot, as 'not_attempted' with the reason: a
            %% cluster whose CA cannot issue CRLs legitimately has none
            %% (MB-73096), and an omitted entry makes that indistinguishable
            %% from a version that does not generate one at all.
            Status = #crl_reload_status{result = not_attempted,
                                        time   = undefined,
                                        errors = [?NO_OOTB_CRL_ERROR]},
            State#state{generated = #{},
                        generated_file_state =
                            #{?GENERATED_CRL_NAME => Status}};
        CrlPem when is_binary(CrlPem) ->
            Name = ?GENERATED_CRL_NAME,
            Checksum = file_checksum(CrlPem),
            case maps:get(Name, Generated, undefined) of
                Checksum when not ForceReload, is_map_key(Name, GenFS) ->
                    %% Already loaded, and we know when. The status check is
                    %% what makes the boot path load: populate_cache_from_dir/2
                    %% seeds the checksum from disk but no load status, so the
                    %% first reconcile still runs and records the load time.
                    State;
                _ ->
                    load_generated_crl(Name, CrlPem, TrustedCAs, State)
            end
    end.

-spec load_generated_crl(string(), binary(), [binary()], #state{}) -> #state{}.
load_generated_crl(Name, CrlPem, TrustedCAs,
                   #state{generated = Generated,
                          generated_file_state = GenFS} = State) ->
    TS = calendar:universal_time(),
    maybe
        {ok, Entries} ?= decode_and_verify_crl(CrlPem, TrustedCAs, true),
        {ok, Checksum} ?= add_to_cache(generated, Name, CrlPem, Entries,
                                       trusted_cas_version(TrustedCAs)),
        notify_load(success),
        Status = #crl_reload_status{result = loaded, time = TS, errors = []},
        State#state{generated = maps:put(Name, Checksum, Generated),
                    generated_file_state = maps:put(Name, Status, GenFS)}
    else
        {error, Reason} ->
            notify_load(failed),
            ErrorStrings = format_load_errors(Reason),
            ?log_error("Failed to load the OOTB CRL:~n~s",
                       [lists:join(<<"\n">>, ErrorStrings)]),
            %% 'generated' is left alone: the copy we already hold (if any) is
            %% still the one on disk and in the cache.  Its checksum no longer
            %% matches chronicle, so the next reconcile retries.
            BadStatus = #crl_reload_status{result = failed, time = TS,
                                           errors = ErrorStrings},
            State#state{generated_file_state = maps:put(Name, BadStatus, GenFS)}
    end.

%% misc:mkdir_p/1 returns ok when the directory already exists, so any error
%% here is genuine.  We return it so init/1 crashes the gen_server.
-spec ensure_dir(file:filename_all()) -> ok | {error, term()}.
ensure_dir(Dir) ->
    case misc:mkdir_p(Dir) of
        ok -> ok;
        {error, Reason} ->
            ?log_error("Failed to create CRL directory ~p: ~p", [Dir, Reason]),
            {error, Reason}
    end.

%% Decode every CRL file in Dir, insert into the cache, and return a
%% base-name => checksum map.  Files that fail to read or decode are
%% skipped (and left on disk for diagnosis).  Dot-files are ignored.
-spec populate_cache_from_dir(file:filename_all(), [binary()]) ->
          active_files().
populate_cache_from_dir(Dir, TrustedCAs) ->
    Names = case file:list_dir(Dir) of
                {ok, Ns} ->
                    [N || N <- Ns, N =/= [], hd(N) =/= $.,
                          filename:extension(N) =/= ".etag"];
                {error, _} -> []
            end,
    Version = trusted_cas_version(TrustedCAs),
    lists:foldl(
      fun (Name, Acc) ->
              Path = filename:join(Dir, Name),
              case file:read_file(Path) of
                  {ok, Binary} ->
                      case decode_and_verify_crl(Binary, TrustedCAs, true) of
                          {ok, Entries} ->
                              CacheEntries =
                                  [{E#entry_result.issuer, E#entry_result.der,
                                    entry_to_map(E, Version)}
                                   || E <- Entries],
                              cb_crl_cache:insert_file(Path, CacheEntries),
                              ?log_debug("CRL seeded from ~p", [Path]),
                              maps:put(Name, file_checksum(Binary), Acc);
                          {error, Reason} ->
                              ?log_error("Skipping undecodable CRL ~p: ~p",
                                         [Path, Reason]),
                              Acc
                      end;
                  {error, eisdir} ->
                      %% Ignore directories
                      Acc;
                  {error, Reason} ->
                      ?log_error("Failed to read CRL ~p: ~p",
                                 [Path, Reason]),
                      Acc
              end
      end, #{}, Names).

default_local_crl_source_dir() ->
    filename:join(path_config:component_path(data, "inbox"), "crls").

%%%===================================================================
%%% Push config helpers (used by get_push_config/0)
%%%===================================================================

%% Build the file-version list for the push config.
%% Returns [{PathBin, ChecksumBin}] for all currently-held CRL files.
-spec build_file_versions(#state{}) -> [{binary(), binary()}].
build_file_versions(#state{loaded_locally   = LoadedLocally,
                           uploaded         = Uploaded,
                           generated        = Generated,
                           loaded_from_urls = LoadedFromUrls}) ->
    LocalDir     = local_crls_dir(),
    UploadDir    = crls_dir(),
    GeneratedDir = generated_crls_dir(),
    UrlDir       = url_crls_dir(),
    [{iolist_to_binary(filename:join(LocalDir, N)), Cs}
     || {N, Cs} <- maps:to_list(LoadedLocally)] ++
    [{iolist_to_binary(filename:join(UploadDir, N)), Cs}
     || {N, Cs} <- maps:to_list(Uploaded)] ++
    [{iolist_to_binary(filename:join(GeneratedDir, N)), Cs}
     || {N, Cs} <- maps:to_list(Generated)] ++
    [{iolist_to_binary(filename:join(UrlDir, N)), Cs}
     || {N, Cs} <- maps:to_list(LoadedFromUrls)].

%%%===================================================================
%%% Status helpers (used by get_status/1)
%%%===================================================================

%% Build the crl_status() answered by the status / reload endpoints: the
%% per-file list, plus the poll directory reported separately from it.
%%
%% 'files' holds one entry per file, all values RPC-safe.
%% Poll-based files (source = local_dir) come from file_state and
%% loaded_locally, either of which can hold a file the other does not
%% (see poll_file_records/2).  Uploaded files (source = uploaded) are driven by
%% the chronicle crl_files key (the authoritative list); a file in
%% chronicle but not yet downloaded appears with status not_loaded.
%%
%% Each map contains:
%%   filename    — binary base name
%%   source      — file_source()
%%   status      — file_status()
%%   entries     — per-entry breakdown, each with an entry_status()
%%   last_reload — last_reload()
%%
%% 'poll_directory' is the state of the configured directory itself, which
%% describes no file and so is reported outside the list, in its own
%% vocabulary (see dir_report/3).
-spec build_status_map([binary()], boolean(), #state{}) -> crl_status().
build_status_map(TrustedDerCAs, Recalculate,
                 #state{file_state       = FS,
                        dir_report       = DirReport,
                        loaded_locally   = LoadedLocally,
                        uploaded         = Uploaded,
                        generated        = Generated,
                        generated_file_state = GeneratedFS,
                        url_file_state   = UrlFS,
                        loaded_from_urls = LoadedFromUrls}) ->
    LocalDir     = local_crls_dir(),
    UploadedDir  = crls_dir(),
    GeneratedDir = generated_crls_dir(),
    UrlDir       = url_crls_dir(),
    FileStatus   = status_fun(TrustedDerCAs, Recalculate),
    %% Poll-based entries — one per file the last scan recorded, plus the
    %% local copies it has no record of.
    PollList =
        maps:fold(
          fun (Name, ReloadStatus, Acc) ->
                  NameBin = list_to_binary(Name),
                  {Status, Entries} =
                      case maps:is_key(Name, LoadedLocally) of
                          true ->
                              FileStatus(filename:join(LocalDir, Name));
                          false ->
                              {not_loaded, []}
                      end,
                  [#{filename    => NameBin,
                     source      => local_dir,
                     status      => Status,
                     entries     => Entries,
                     last_reload => last_reload_map(ReloadStatus)} | Acc]
          end, [], poll_file_records(FS, LoadedLocally)),
    %% Uploaded entries — chronicle map is the authoritative list.
    UploadedList =
        lists:map(
          fun ({NameBin, #{checksum := ExpectedChecksum,
                           upload_timestamp := UploadTS}}) ->
                  Name = binary_to_list(NameBin),
                  CrlPath = filename:join(UploadedDir, Name),
                  {Status, Entries} =
                      case maps:is_key(Name, Uploaded) of
                          true -> FileStatus(CrlPath);
                          false -> {not_loaded, []}
                      end,
                  LastReload = upload_file_status_map(Name, Uploaded,
                                                      UploadTS,
                                                      ExpectedChecksum),
                  #{filename    => NameBin,
                    source      => uploaded,
                    status      => Status,
                    entries     => Entries,
                    last_reload => LastReload}
          end, maps:to_list(get_crl_files_metadata())),
    %% URL-fetched entries — url_file_state is the authoritative list.
    UrlList =
        maps:fold(
          fun (URL, ReloadStatus, Acc) ->
                  Name    = url_filename(URL),
                  CrlPath = filename:join(UrlDir, Name),
                  {Status, Entries} =
                      case maps:is_key(Name, LoadedFromUrls) of
                          true ->
                              FileStatus(CrlPath);
                          false ->
                              {not_loaded, []}
                      end,
                  [#{filename    => iolist_to_binary(URL),
                     source      => url,
                     status      => Status,
                     entries     => Entries,
                     last_reload =>
                         last_reload_map(ReloadStatus)} | Acc]
          end, [], UrlFS),
    %% Generated (OOTB) CRL entries — generated_file_state is the authoritative
    %% list, so a CRL that failed to load, or that the cluster does not have at
    %% all, is reported rather than omitted.
    GeneratedList =
        maps:fold(
          fun (Name, ReloadStatus, Acc) ->
                  {Status, Entries} =
                      case maps:is_key(Name, Generated) of
                          true ->
                              FileStatus(filename:join(GeneratedDir, Name));
                          false ->
                              {not_loaded, []}
                      end,
                  [#{filename    => list_to_binary(Name),
                     source      => generated,
                     status      => Status,
                     entries     => Entries,
                     last_reload => last_reload_map(ReloadStatus)} | Acc]
          end, [], GeneratedFS),
    #{files          => PollList ++ UploadedList ++ GeneratedList ++ UrlList,
      %% 'undefined' when no poll directory is configured: nothing to report
      %% on.  A configured one is always reported, whether or not it yielded
      %% any files — a directory that is unreadable, or has not been created
      %% yet, used to be indistinguishable from an empty one (MB-72969).
      poll_directory => DirReport}.

%% Every poll-based file to report, keyed by base name: what the last scan
%% recorded of it, or 'undefined' for a local copy no scan has a record of.
%% The two sets are not the same one.  A file that failed to load has a record
%% and no local copy, and its errors are the whole point of reporting it.  A
%% local copy with no record is what a directory that could not be listed
%% leaves behind: the scan keeps what was loaded before it (a failed scan
%% never makes things worse), so the copies seeded from config/crls/local at
%% boot stay in the cache, in use for revocation, with nothing in file_state
%% to go with them.  Reported as not_attempted (last_reload_map/1) rather than
%% left out - the expiry alerts are driven off this list.
-spec poll_file_records(file_state(), active_files()) ->
          #{string() => reload_status() | undefined}.
poll_file_records(FS, LoadedLocally) ->
    Scanned = maps:fold(
                fun (Path, ReloadStatus, Acc) ->
                        maps:put(filename:basename(Path), ReloadStatus, Acc)
                end, #{}, FS),
    maps:merge(maps:map(fun (_, _) -> undefined end, LoadedLocally), Scanned).

%% How one file's status gets answered.  One 'now' and one CA-set version for
%% the whole snapshot, so every entry in it is judged against the same reading
%% of both.
-spec status_fun([binary()], boolean()) ->
          fun((file:filename_all()) -> {file_status(), [crl_entry()]}).
status_fun(TrustedDerCAs, Recalculate) ->
    Version = trusted_cas_version(TrustedDerCAs),
    Now = calendar:universal_time(),
    WarningSecs = crl_expiration_warning_days() * 24 * 60 * 60,
    Fraction = crl_warning_validity_fraction(),
    fun (Path) ->
            case file_entries(Path, TrustedDerCAs, Version, Recalculate) of
                [] ->
                    {not_loaded, []};
                Cached ->
                    Entries = [current_view(E, Now, WarningSecs, Fraction)
                               || E <- Cached],
                    {aggregate_status(Entries), Entries}
            end
    end.

%% Maps current status of an uploaded file to a status map
-spec upload_file_status_map(file:filename_all(), active_files(),
                             calendar:datetime(), binary()) -> last_reload().
upload_file_status_map(Name, UploadedMap, UploadTS, ExpectedChecksum) ->
    case maps:get(Name, UploadedMap, undefined) of
        ExpectedChecksum ->
            #{result => uploaded, time => UploadTS, errors => []};
        undefined ->
            %% The file is registered in chronicle but this node has not
            %% downloaded it from the uploading node yet.
            #{result => not_yet_synced,
              time   => UploadTS,
              errors => [<<"Synchronization in progress (file is missing)">>]};
        GotChecksum ->
            %% Stale checksum
            Msg = io_lib:format("Synchronization in progress "
                                "(checksum mismatch: expected ~s, got ~s)",
                                [ExpectedChecksum, GotChecksum]),
            #{result => checksum_mismatch,
              time   => UploadTS,
              errors => [iolist_to_binary(Msg)]}
    end.

%% Reduce per-entry results to a single file-level status, worst-first.
-spec aggregate_status([crl_entry()]) -> entry_status().
aggregate_status(Results) ->
    Statuses = [R || #{status := R} <- Results],
    case lists:member(expired, Statuses) of
        true -> expired;
        false ->
            case lists:member(not_yet_valid, Statuses) of
                true -> not_yet_valid;
                false ->
                    case lists:member(untrusted, Statuses) of
                        true -> untrusted;
                        false ->
                            case lists:member(invalid, Statuses) of
                                true  -> invalid;
                                false -> active
                            end
                    end
            end
    end.

%% Convert a per-entry verify result to a plain (RPC-safe) map.
-spec entry_to_map(entry_result(), integer()) -> cached_crl_entry().
entry_to_map(#entry_result{result = Result,
                           issuer      = Issuer,
                           this_update = ThisUpdate,
                           next_update = NextUpdate,
                           der         = Der,
                           crl_number  = CrlNum}, CasVersion) ->
    #{issuer      => iolist_to_binary(ns_server_cert:format_name(Issuer)),
      status      => entry_status(Result),
      this_update => ThisUpdate,
      next_update => NextUpdate,
      checksum    => file_checksum(Der),
      crl_number  => CrlNum,
      cas_version => CasVersion}.

%% Identifies the set of trusted CAs a status was decided against; a change to
%% it is what makes a cached status stop being an answer.
-spec trusted_cas_version([binary()]) -> integer().
trusted_cas_version(TrustedDerCAs) ->
    erlang:phash2(lists:sort(TrustedDerCAs)).

%% Recalculating decodes every CRL of the file and verifies it now.  Otherwise
%% the cached entries are used - except that entries decided against a
%% different set of CAs are no longer answers, so those are verified again and
%% the result kept.  Nothing else notices a CA being removed: the CRL data
%% itself does not change when it happens.
-spec file_entries(file:filename_all(), [binary()], integer(), boolean()) ->
          [cached_crl_entry()].
file_entries(Path, TrustedDerCAs, Version, true) ->
    [verify_cached_der(Der, TrustedDerCAs, Version)
     || Der <- cb_crl_cache:get_file_crls(Path)];
file_entries(Path, TrustedDerCAs, Version, false) ->
    case cb_crl_cache:get_file_crls_meta(Path) of
        [] ->
            [];
        Cached ->
            case lists:all(fun (#{cas_version := V}) -> V =:= Version end,
                           Cached) of
                true ->
                    Cached;
                false ->
                    Entries = file_entries(Path, TrustedDerCAs, Version, true),
                    ok = cb_crl_cache:set_file_meta(Path, Entries),
                    Entries
            end
    end.

%% Expired CRLs are accepted whatever allow_expired_crls says: age_entry/2
%% re-applies the validity window on every read, so a status that is kept must
%% not depend on the time it was taken.
-spec verify_cached_der(binary(), [binary()], integer()) -> cached_crl_entry().
verify_cached_der(Der, TrustedDerCAs, Version) ->
    case decode_and_verify_crl(Der, TrustedDerCAs, true) of
        {ok, [Result]} -> entry_to_map(Result, Version);
        {error, _}     -> invalid_entry_map(Version)
    end.

%% Completes a cached entry: the validity window re-applied to the status, and
%% the one answer that depends on the moment of asking rather than on anything
%% the cache holds.  It is answered on the node holding the CRL because with
%% clocks out of step, another node's reading of it would be wrong.
-spec current_view(cached_crl_entry(), calendar:datetime(), non_neg_integer(),
                   non_neg_integer()) -> crl_entry().
current_view(Cached, Now, WarningSecs, Fraction) ->
    #{status := Status, this_update := ThisUpdate,
      next_update := NextUpdate} = Entry = age_entry(Cached, Now),
    Warning = effective_warning(ThisUpdate, NextUpdate, WarningSecs, Fraction),
    ExpiresSoon = Status =:= active andalso NextUpdate =/= undefined
        andalso secs(NextUpdate) =< secs(Now) + Warning,
    Entry#{expires_soon => ExpiresSoon}.

%% The warning window applied to a single entry: the configured window, capped
%% at 1/Fraction of the entry's own validity period (thisUpdate..nextUpdate).
%% Without the cap a CRL re-issued more often than the configured window —
%% e.g. a delta CRL published every 24h against the default 3-day window —
%% would spend its entire life inside the window and warn continuously; with
%% it, such a CRL warns only once its routine replacement is overdue.  A
%% Fraction of 0 disables the cap, and an entry with no thisUpdate (or no
%% nextUpdate, where no time-based state applies) uses the window as is.
-spec effective_warning(calendar:datetime() | undefined,
                        calendar:datetime() | undefined,
                        non_neg_integer(), non_neg_integer()) ->
          non_neg_integer().
effective_warning(_ThisUpdate, _NextUpdate, WarningSecs, 0) ->
    WarningSecs;
effective_warning(ThisUpdate, NextUpdate, WarningSecs, Fraction)
  when ThisUpdate =/= undefined, NextUpdate =/= undefined ->
    Validity = max(0, secs(NextUpdate) - secs(ThisUpdate)),
    min(WarningSecs, Validity div Fraction);
effective_warning(_ThisUpdate, _NextUpdate, WarningSecs, _Fraction) ->
    WarningSecs.

secs(DateTime) ->
    calendar:datetime_to_gregorian_seconds(DateTime).

%% A CRL verified as usable can still fall out of its validity window later.
%% Time beats the cached verdict, matching verify_crl/3, which checks the
%% window before the signature.
-spec age_entry(cached_crl_entry(), calendar:datetime()) -> cached_crl_entry().
age_entry(#{this_update := ThisUpdate,
            next_update := NextUpdate} = Entry, Now) ->
    case time_status(ThisUpdate, NextUpdate, Now) of
        active     -> Entry;
        TimeStatus -> Entry#{status := TimeStatus}
    end.

%% Map a per-entry verify result to the reported status.  A usable entry is
%% 'active', not 'ok': entries use the same vocabulary as the file-level status
%% (see aggregate_status/1), so that a single response never describes the same
%% healthy CRL with two different words.
-spec entry_status(ok | {error, term()}) -> entry_status().
entry_status(ok)                              -> active;
entry_status({error, crl_expired})            -> expired;
entry_status({error, crl_not_yet_valid})      -> not_yet_valid;
entry_status({error, crl_issuer_not_trusted}) -> untrusted;
entry_status({error, _})                      -> invalid.

%% Stand-in entry for a cached CRL that no longer decodes.
-spec invalid_entry_map(integer()) -> cached_crl_entry().
invalid_entry_map(CasVersion) ->
    #{issuer      => <<"unknown">>,
      status      => invalid,
      this_update => undefined,
      next_update => undefined,
      checksum    => <<>>,
      crl_number  => undefined,
      cas_version => CasVersion}.

%% Convert a stored #crl_reload_status{} to a plain (RPC-safe) map.
%% 'undefined' (no attempt recorded yet) maps to a not_attempted result.
-spec last_reload_map(#crl_reload_status{} | undefined) -> last_reload().
last_reload_map(undefined) ->
    #{result => not_attempted, time => undefined, errors => []};
last_reload_map(#crl_reload_status{result = Result, time = Time,
                                   errors = Errors}) ->
    #{result => Result, time => Time, errors => Errors}.

%%%===================================================================
%%% Error-string helpers (used to populate last_reload.errors)
%%%===================================================================

%% Build a human-readable string for a single invalid entry.
-spec entry_error_text(entry_result()) -> binary().
entry_error_text(#entry_result{result = {error, Reason}, issuer = Issuer}) ->
    IssuerStr = iolist_to_binary(ns_server_cert:format_name(Issuer)),
    Detail = reason_string(Reason),
    iolist_to_binary([<<"Entry issued by '">>, IssuerStr, <<"': ">>, Detail]).

crl_issuer_text(#entry_result{issuer = Issuer}) ->
    ns_server_cert:format_name(Issuer).

crl_version_text(#entry_result{crl_number = Num, this_update = TU}) ->
    NumStr = case Num of
                 undefined -> "none";
                 _         -> integer_to_list(Num)
             end,
    TUStr = case TU of
                undefined -> <<"none">>;
                _         -> menelaus_util:format_server_time(TU)
            end,
    io_lib:format("CRL Number ~s, thisUpdate ~s", [NumStr, TUStr]).

-spec reason_string(term()) -> binary().
reason_string(crl_expired)            -> <<"CRL expired">>;
reason_string(crl_not_yet_valid)      -> <<"CRL not yet valid">>;
reason_string(crl_issuer_not_trusted) -> <<"CRL issuer not trusted">>;
reason_string({unrecognized_critical_extension, OID}) ->
    misc:format_bin("unrecognized critical extension ~s", [format_oid(OID)]);
reason_string(Other) ->
    iolist_to_binary(io_lib:format("~p", [Other])).

%% Render an extension OID in the usual dotted form.  A decoded extnID is
%% always a tuple of integers; anything else is only possible if OTP changes
%% the representation, so fall back to the raw term rather than crashing an
%% error path.
-spec format_oid(term()) -> iolist().
format_oid(OID) when is_tuple(OID) ->
    case lists:all(fun is_integer/1, tuple_to_list(OID)) of
        true ->
            lists:join(".", [integer_to_list(N) || N <- tuple_to_list(OID)]);
        false ->
            io_lib:format("~p", [OID])
    end;
format_oid(Other) ->
    io_lib:format("~p", [Other]).

%% Compute a SHA-256 hex digest of raw file content.
-spec file_checksum(binary()) -> binary().
file_checksum(Binary) ->
    Hash = crypto:hash(sha256, Binary),
    iolist_to_binary([io_lib:format("~2.16.0b", [B]) || <<B>> <= Hash]).

%%%===================================================================
%%% URL-fetching helpers
%%%===================================================================

%% Derive the on-disk base name for a URL-fetched CRL.
%% Uses SHA-256 of the URL so the name is deterministic, unique per URL,
%% and filesystem-safe (64 lowercase hex chars).
-spec url_filename(binary()) -> string().
url_filename(URL) ->
    <<H:256/big-unsigned-integer>> = crypto:hash(sha256, URL),
    lists:flatten(io_lib:format("~64.16.0b.crl", [H])).

%% Return the path of the ETag sidecar file for a given CRL path.
-spec etag_path(file:filename_all()) -> file:filename_all().
etag_path(CrlPath) -> filename:rootname(CrlPath) ++ ".etag".

%% Read a stored ETag from its sidecar file.
%% Returns undefined when no sidecar exists or it cannot be read.
-spec read_etag(file:filename_all()) -> binary() | undefined.
read_etag(CrlPath) ->
    ETagPath = etag_path(CrlPath),
    case file:read_file(ETagPath) of
        {ok, ETag} -> string:trim(ETag);
        {error, enoent} -> undefined; %% expected
        {error, Reason} ->
            %% Not expected, not critical though. Will redownload the file
            ?log_warning("Failed to read etag file ~s: ~p", [ETagPath, Reason]),
            undefined
    end.

%% Write an ETag to its sidecar file atomically.
-spec write_etag(file:filename_all(), binary() | undefined) ->
          ok | {error, term()}.
write_etag(CrlPath, undefined) ->
    %% Server haven't sent us an etag
    %% Make sure we don't have any old etags on disk for that CRL
    ETagPath = etag_path(CrlPath),
    case file:delete(ETagPath) of
        ok -> ok;
        {error, enoent} -> ok;
        {error, Reason} ->
            ?log_warning("Failed to delete etag file ~s: ~p",
                         [ETagPath, Reason]),
            {error, Reason}
    end;
write_etag(CrlPath, ETag) when is_binary(ETag) ->
    ETagPath = etag_path(CrlPath),
    case misc:atomic_write_file(ETagPath, ETag) of
        ok -> ok;
        {error, Reason} ->
            ?log_warning("Failed to write etag file ~s: ~p",
                         [ETagPath, Reason]),
            {error, Reason}
    end.

%% Extract the ETag value from HTTP response headers (case-insensitive).
-spec get_etag_header([{string(), string()}]) -> binary() | undefined.
get_etag_header(Headers) ->
    Lower = [{string:to_lower(K), V} || {K, V} <- Headers],
    case lists:keyfind("etag", 1, Lower) of
        {_, ETag} -> iolist_to_binary(string:trim(ETag));
        false     -> undefined
    end.

%% Fetch all configured URLs and update the state accordingly.
-spec fetch_all_urls([binary()], boolean(), [binary()], #state{}) -> #state{}.
fetch_all_urls(URLList, Force, TrustedCAs, State) ->
    TS = calendar:universal_time(),
    lists:foldl(fun (URL, S) ->
                    fetch_one_url(URL, TS, Force, TrustedCAs, S)
                end, State, URLList).

%% Fetch a single URL using a conditional GET (If-None-Match when an ETag
%% is stored).  Updates url_file_state and loaded_from_urls in the state.
%%
%%   304 Not Modified → keep existing cached file; record loaded status.
%%   200 OK           → verify and install; store new ETag if present.
%%   Other / error    → record failure; leave any existing good copy.
-spec fetch_one_url(binary(), calendar:datetime(), boolean(), [binary()],
                    #state{}) -> #state{}.
fetch_one_url(URL, TS, Force, TrustedCAs,
              #state{url_file_state = UrlFS} = State) ->
    Name = url_filename(URL),
    CrlPath = filename:join(url_crls_dir(), Name),
    %% Use ETag from state when available; read the .etag sidecar from disk
    %% only on first access after startup.
    StoredETag = case maps:find(URL, UrlFS) of
                     {ok, #crl_reload_status{etag = ET}} -> ET;
                     error -> read_etag(CrlPath)
                 end,
    ReqHeaders = case StoredETag of
                     undefined -> [];
                     _ETag when Force -> [];
                     ETag when is_binary(ETag) -> [{"If-None-Match", ETag}]
                 end,
    URLStr = binary_to_list(URL),
    ?log_debug("CRL URL fetching ~s (etag=~p)", [URL, StoredETag]),
    case lhttpc:request(URLStr, "GET", ReqHeaders, [],
                        ?URL_FETCH_TIMEOUT_MS, url_fetch_options(URLStr)) of
        {ok, {{304, _}, _, _}} ->
            %% Deliberately not counted as a load: nothing was fetched or
            %% installed, and this is what every poll of an unchanged URL
            %% returns (see notify_load/1).
            ?log_debug("CRL URL ~s: 304 Not Modified", [URL]),
            Status = #crl_reload_status{etag = StoredETag,
                                        result = loaded,
                                        time = TS,
                                        errors = []},
            State#state{url_file_state = maps:put(URL, Status, UrlFS)};
        {ok, {{200, _}, RespHeaders, Body}} ->
            ResponseETag = get_etag_header(RespHeaders),
            ?log_debug("CRL URL ~s: 200 (etag=~p)", [URL, ResponseETag]),
            install_url_crl(URL, Name, CrlPath, Body, ResponseETag, StoredETag,
                            TS, TrustedCAs, State);
        {ok, {{HttpStatus, _}, _, Body}} ->
            notify_load(failed),
            ?log_warning("CRL URL ~s: unexpected HTTP status ~p~nBody: ~p",
                            [URL, HttpStatus, Body]),
            R = {http_status, HttpStatus, Body},
            Status = #crl_reload_status{etag = StoredETag,
                                        result = failed,
                                        time   = TS,
                                        errors = format_load_errors(R)},
            State#state{url_file_state = maps:put(URL, Status, UrlFS)};
        {error, Reason} ->
            notify_load(failed),
            ?log_warning("CRL URL ~s: fetch failed: ~p", [URL, Reason]),
            R = {http_failed, Reason},
            Status = #crl_reload_status{etag = StoredETag,
                                        result = failed,
                                        time   = TS,
                                        errors = format_load_errors(R)},
            State#state{url_file_state = maps:put(URL, Status, UrlFS)}
    end.

%% Peer verification is disabled to avoid a chicken-and-egg problem: fully
%% verifying the server certificate would need a CRL, possibly the very one
%% being downloaded. The CRL's signature, checked against the trusted CAs,
%% proves who issued it; check_url_crl/3 makes sure it is the right one.
url_fetch_options("https://" ++ _) ->
    [{connect_options, [{verify, verify_none}]}];
url_fetch_options(_) ->
    [].

%% Verify a downloaded CRL body and install it into the cache.
%% On success the file and its ETag sidecar are written atomically.
%% On failure any existing good copy is left untouched.
-spec install_url_crl(binary(), string(), file:filename_all(),
                      binary(), binary() | undefined, binary() | undefined,
                      calendar:datetime(), [binary()], #state{}) -> #state{}.
install_url_crl(URL, Name, CrlPath, Body, NewETag, CurETag, TS, TrustedCAs,
                #state{loaded_from_urls = LoadedFromUrls,
                       url_file_state = UrlFS} = State) ->
    AllowExpired = ?get_param(allow_expired_crls, false),
    maybe
        {ok, Results} ?= decode_and_verify_crl(Body, TrustedCAs, AllowExpired),
        %% RFC 5280 4.2.1.13: a CRL URL serves a single CRL.
        {ok, New} ?= case Results of
                         [R0] -> {ok, R0};
                         _    -> {error, {not_single_crl, length(Results)}}
                     end,
        Bad = [R || R <- Results, R#entry_result.result =/= ok],
        ok ?= case Bad of
                  [] -> ok;
                  [_ | _] -> {error, {bad_crl_entries, Bad}}
              end,
        ok ?= check_url_crl(CrlPath, New, TrustedCAs),
        {ok, Checksum} ?= add_to_cache(url, Name, Body, Results,
                                       trusted_cas_version(TrustedCAs)),
        Errors = case write_etag(CrlPath, NewETag) of
                     ok -> [];
                     {error, R} -> format_load_errors({etag_save, R})
                 end,
        ?log_debug("CRL URL ~p: installed (~b bytes)", [URL, byte_size(Body)]),
        %% A failed ETag write leaves Errors non-empty but the CRL itself is
        %% loaded, so this is still a successful load.
        notify_load(success),
        Status = #crl_reload_status{etag = NewETag,
                                    result = loaded,
                                    time   = TS,
                                    errors = Errors},
        State#state{url_file_state = maps:put(URL, Status, UrlFS),
                    loaded_from_urls = maps:put(Name, Checksum, LoadedFromUrls)}
    else
        {error, Reason} ->
            notify_load(failed),
            ErrorStrings = format_load_errors(Reason),
            ?log_warning("Failed to install CRL from URL ~s:~n~s",
                         [URL, lists:join(<<"\n">>, ErrorStrings)]),
            ErrStatus = #crl_reload_status{etag = CurETag,
                                           result = failed,
                                           time   = TS,
                                           errors = ErrorStrings},
            State#state{url_file_state = maps:put(URL, ErrStatus, UrlFS)}
    end.

%% Anyone who can answer the request can serve a CRL from a URL, and every CRL
%% a CA has issued is just as validly signed.  An older one would make the
%% certificates revoked since good again; another of the CA's CRLs (another
%% partition, or a delta in place of the base) would drop the revocations this
%% one holds.  So a download must be a later issue of the CRL loaded from the
%% same URL before.  A cached CRL from a CA no longer trusted is not compared
%% with: that CA's certificates are refused anyway.  An expired one is.
-spec check_url_crl(file:filename_all(), entry_result(), [binary()]) ->
          ok | {error, {crl_changed | older_crl, entry_result(),
                        entry_result()}}.
check_url_crl(CrlPath, New, TrustedCAs) ->
    Cached = [R || Der <- cb_crl_cache:get_file_crls(CrlPath),
                   {ok, Rs} <- [decode_and_verify_crl(Der, TrustedCAs, true)],
                   #entry_result{result = ok} = R <- Rs],
    check_replaces(Cached, New).

-spec check_replaces([entry_result()], entry_result()) ->
          ok | {error, {crl_changed | older_crl, entry_result(),
                        entry_result()}}.
check_replaces([], _New) ->
    ok;
check_replaces([Cached], New) ->
    case {crl_key(Cached) =:= crl_key(New), is_older(New, Cached)} of
        {false, _}    -> {error, {crl_changed, Cached, New}};
        {true, true}  -> {error, {older_crl, Cached, New}};
        {true, false} -> ok
    end.

%% Besides the issuer, tells apart the CRLs one issuer publishes side by side:
%% partitions (each names its own IssuingDistributionPoint) and a base CRL vs
%% its delta CRLs.
crl_key(#entry_result{issuer = Issuer, der = Der}) ->
    #'CertificateList'{tbsCertList = TBS} =
        public_key:der_decode('CertificateList', Der),
    Exts = case TBS#'TBSCertList'.crlExtensions of
               asn1_NOVALUE -> [];
               E            -> E
           end,
    IDP = case pubkey_cert:select_extension(
                 ?'id-ce-issuingDistributionPoint', Exts) of
              undefined                   -> undefined;
              #'Extension'{extnValue = V} -> iolist_to_binary(V)
          end,
    IsDelta = pubkey_cert:select_extension(?'id-ce-deltaCRLIndicator',
                                           Exts) =/= undefined,
    {public_key:pkix_normalize_name(Issuer), IDP, IsDelta}.

%% The CRL Number decides: RFC 5280 5.2.3 defines it to tell which CRL
%% supersedes another.  thisUpdate is only the CA's clock, which can be set
%% back, so it is compared only when the numbers can't tell.  A thisUpdate
%% that could not be read counts as older than any other, as in
%% cb_crl:crl_order_key/1.
-spec is_older(entry_result(), entry_result()) -> boolean().
is_older(#entry_result{crl_number = N1}, #entry_result{crl_number = N2})
  when is_integer(N1), is_integer(N2), N1 =/= N2 ->
    N1 < N2;
is_older(#entry_result{this_update = undefined},
         #entry_result{this_update = T2}) ->
    T2 =/= undefined;
is_older(#entry_result{}, #entry_result{this_update = undefined}) ->
    false;
is_older(#entry_result{this_update = T1}, #entry_result{this_update = T2}) ->
    T1 < T2.

%% Try PEM first; public_key:pem_decode/1 returns [] for non-PEM input so
%% calling it on a DER binary is safe.  It does raise, however, if the input
%% has a PEM header but a malformed body (base64:mime_decode/1 is called
%% unguarded on it), and the input here is user supplied, so catch that and
%% treat it as an invalid CRL rather than falling back to DER.
-spec decode_crl(binary()) ->
          {ok, [{public_key:issuer_name(), #'CertificateList'{}, binary()}]} |
          {error, term()}.
decode_crl(Binary) ->
    try public_key:pem_decode(Binary) of
        [_ | _] = Entries ->
            HandleEntry =
                fun ({'CertificateList', Der, not_encrypted}) ->
                        case decode_der_crl(Der) of
                            {ok, Issuer, Decoded} ->
                                {true, {Issuer, Decoded, Der}};
                            {error, Reason} ->
                                throw({error, Reason})
                        end;
                    ({'CertificateList', _, _}) ->
                        throw({error, encrypted_crl});
                    ({EntryType, _, _}) ->
                        ?log_debug("Ignoring entry '~p' which doesn't "
                                   "seem to be a CRL entry", [EntryType]),
                        false
                end,
            try lists:filtermap(HandleEntry, Entries) of
                [] ->
                    {error, no_crl_entry_in_pem};
                Triples ->
                    {ok, Triples}
            catch
                throw:{error, R} -> {error, R}
            end;
        [] ->
            case decode_der_crl(Binary) of
                {ok, Issuer, Decoded} -> {ok, [{Issuer, Decoded, Binary}]};
                {error, _} = Err      -> Err
            end
    catch
        _:Err -> {error, {invalid_crl, Err}}
    end.

%% Decode a single DER-encoded CRL and return its raw (non-normalized) issuer
%% together with the decoded record.
%% Issuer normalization is the responsibility of cb_crl_cache:insert_file/3.
-spec decode_der_crl(binary()) ->
          {ok, public_key:issuer_name(), #'CertificateList'{}} |
          {error, term()}.
decode_der_crl(Der) ->
    try public_key:der_decode('CertificateList', Der) of
        #'CertificateList'{
            tbsCertList = #'TBSCertList'{issuer = Issuer}} = Decoded ->
            {ok, Issuer, Decoded}
    catch
        _:Err -> {error, {invalid_crl, Err}}
    end.

%%%===================================================================
%%% CRL verification (RFC 5280 §6.3)
%%%===================================================================

decode_and_verify_crl(Binary, TrustedDerCAs, AllowExpiredCrls) ->
    maybe
        {ok, Triples} ?= decode_crl(Binary),
        {ok, verify_crls(Triples, TrustedDerCAs, AllowExpiredCrls)}
    else
        {error, Reason} ->
            {error, {decode_error, Reason}}
    end.

%% When AllowExpiredCrls is true the thisUpdate/nextUpdate validity window
%% is not checked; only the CRL signature is verified.  This is intended
%% for testing environments where expired CRLs must be loadable.
-spec verify_crls(
        [{public_key:issuer_name(), #'CertificateList'{}, binary()}],
        [binary()],
        AllowExpiredCrls :: boolean()) -> [entry_result()].
verify_crls(CRLTriples, TrustedDerCAs, AllowExpiredCrls) ->
    [begin
         Result = verify_crl(Decoded, TrustedDerCAs, AllowExpiredCrls),
         case Result of
             {error, Reason} ->
                 ?log_warning("CRL entry verification failed"
                              " (issuer ~p): ~p", [RawIssuer, Reason]);
             ok -> ok
         end,
         entry_result(Result, T)
     end || {RawIssuer, Decoded, _Der} = T <- CRLTriples].

entry_result(Result, {RawIssuer, Decoded, Der}) ->
    {ThisUpdate, NextUpdate} = crl_times(Decoded),
    #entry_result{result      = Result,
                  issuer      = RawIssuer,
                  this_update = ThisUpdate,
                  next_update = NextUpdate,
                  der         = Der,
                  crl_number  = get_crl_number(Decoded)}.

%% Extract thisUpdate / nextUpdate from a decoded CRL as calendar:datetime()
%% values.  nextUpdate is optional per the ASN.1 spec and may be undefined.
-spec crl_times(#'CertificateList'{}) ->
          {ThisUpdate :: calendar:datetime() | undefined,
           NextUpdate :: calendar:datetime() | undefined}.
crl_times(#'CertificateList'{tbsCertList = TBS}) ->
    TimeToDatetime =
        fun (Raw) ->
                try
                    Secs = pubkey_cert:time_str_2_gregorian_sec(Raw),
                    calendar:gregorian_seconds_to_datetime(Secs)
                catch _:_ -> undefined
                end
        end,
    ThisUpdate = TimeToDatetime(TBS#'TBSCertList'.thisUpdate),
    NextUpdate = case TBS#'TBSCertList'.nextUpdate of
                     asn1_NOVALUE -> undefined;
                     Raw          -> TimeToDatetime(Raw)
                 end,
    {ThisUpdate, NextUpdate}.

%% Top-level CRL verifier: critical extensions first (a structural property of
%% the CRL, so it is checked even when expired CRLs are allowed), then the
%% validity period, then the signature.
-spec verify_crl(#'CertificateList'{}, [binary()], boolean()) ->
          ok | {error, term()}.
verify_crl(CRL, TrustedDerCAs, AllowExpiredCrls) ->
    maybe
        ok ?= check_critical_extensions(CRL),
        ok ?= case AllowExpiredCrls of
                  true -> ok;
                  false -> check_crl_validity(CRL)
              end,
        ok ?= verify_crl_signature(CRL, TrustedDerCAs)
    end.

%% RFC 5280 §6.3.3 step (a): check thisUpdate ≤ now ≤ nextUpdate.
-spec check_crl_validity(#'CertificateList'{}) -> ok | {error, term()}.
check_crl_validity(Cert) ->
    {ThisUpdate, NextUpdate} = crl_times(Cert),
    case time_status(ThisUpdate, NextUpdate, calendar:universal_time()) of
        active        -> ok;
        not_yet_valid -> {error, crl_not_yet_valid};
        expired       -> {error, crl_expired}
    end.

%% Where a CRL sits in its own validity window at time Now.  The load-time
%% check above and the one re-applied to a cached status both go through here,
%% so the two cannot disagree about what 'expired' means.
-spec time_status(calendar:datetime() | undefined,
                  calendar:datetime() | undefined,
                  calendar:datetime()) -> active | expired | not_yet_valid.
time_status(ThisUpdate, NextUpdate, Now) ->
    if
        ThisUpdate =/= undefined, ThisUpdate > Now -> not_yet_valid;
        NextUpdate =/= undefined, NextUpdate < Now -> expired;
        true                                       -> active
    end.

%% RFC 5280 §5.2/§5.3: a critical extension the application cannot process
%% makes the whole CRL unusable, so reject it here rather than let it reach the
%% cache.  Both the CRL extensions and the per-entry extensions are covered,
%% matching what pubkey_crl:verify_extensions/1 inspects.
-spec check_critical_extensions(#'CertificateList'{}) -> ok | {error, term()}.
check_critical_extensions(#'CertificateList'{tbsCertList = TBS}) ->
    EntryExts =
        [Ext || #'TBSCertList_revokedCertificates_SEQOF'{
                    crlEntryExtensions = Exts} <-
                    revoked_certificates(TBS),
                Ext <- pubkey_cert:extensions_list(Exts)],
    AllExts = pubkey_cert:extensions_list(TBS#'TBSCertList'.crlExtensions) ++
        EntryExts,
    Unhandled = [Id || #'Extension'{critical = true, extnID = Id} <- AllExts,
                       not lists:member(Id, ?RECOGNIZED_CRITICAL_CRL_EXTS)],
    case Unhandled of
        []        -> ok;
        [Id | _]  -> {error, {unrecognized_critical_extension, Id}}
    end.

-spec revoked_certificates(#'TBSCertList'{}) ->
          [#'TBSCertList_revokedCertificates_SEQOF'{}].
revoked_certificates(#'TBSCertList'{revokedCertificates = asn1_NOVALUE}) ->
    [];
revoked_certificates(#'TBSCertList'{revokedCertificates = Revoked}) ->
    Revoked.

%% RFC 5280 §6.3.3 step (f): verify the CRL's signature against the cluster's
%% trusted CAs.
%%
%% Tries public_key:pkix_crl_verify/2 against every trusted CA cert.
%% Returns ok as soon as any cert verifies the signature successfully.
-spec verify_crl_signature(#'CertificateList'{}, [binary()]) ->
          ok | {error, term()}.
verify_crl_signature(CRL, TrustedDerCAs) ->
    case lists:any(
           fun (DerCA) ->
               try
                   public_key:pkix_crl_verify(CRL, DerCA)
               catch
                   C:E:ST ->
                       ?log_error("CRL verify exception ~p:~p~nStacktrace: ~p",
                                  [C, E, ST]),
                       false
               end
           end, TrustedDerCAs) of
        true  -> ok;
        false -> {error, crl_issuer_not_trusted}
    end.

-ifdef(TEST).

%% Fails if a default_config/0 key is missing from (or stale in)
%% crl_config_key_classes/0, forcing every new key to be classified.
crl_config_key_classes_complete_test() ->
    DefaultKeys = lists:sort(maps:keys(default_config())),
    ClassifiedKeys = lists:sort([K || {K, _Class} <- crl_config_key_classes()]),
    Unclassified = DefaultKeys -- ClassifiedKeys,
    Stale = ClassifiedKeys -- DefaultKeys,
    ?assertEqual({unclassified, []}, {unclassified, Unclassified}),
    ?assertEqual({stale, []}, {stale, Stale}).

%% A usable entry must report 'active' — the same word the file-level status
%% uses — and never 'ok' (MB-72988).
entry_status_test() ->
    ?assertEqual(active, entry_status(ok)),
    ?assertEqual(expired, entry_status({error, crl_expired})),
    ?assertEqual(not_yet_valid, entry_status({error, crl_not_yet_valid})),
    ?assertEqual(untrusted, entry_status({error, crl_issuer_not_trusted})),
    ?assertEqual(invalid, entry_status({error, some_other_reason})).

%% aggregate_status/1 reports the worst entry status, and 'active' when every
%% entry is usable.  Entry statuses are what entry_status/1 returns.
aggregate_status_test() ->
    Entries = fun (Statuses) -> [#{status => S} || S <- Statuses] end,
    ?assertEqual(active, aggregate_status(Entries([]))),
    ?assertEqual(active, aggregate_status(Entries([active, active]))),
    ?assertEqual(invalid, aggregate_status(Entries([active, invalid]))),
    ?assertEqual(untrusted, aggregate_status(Entries([untrusted, invalid]))),
    ?assertEqual(not_yet_valid,
                 aggregate_status(Entries([not_yet_valid, untrusted]))),
    ?assertEqual(expired,
                 aggregate_status(Entries([expired, not_yet_valid]))).

%% An uploaded file that is present with the expected content reports
%% 'uploaded'; the two transient states use the declared reload_result()
%% values as well.
upload_file_status_map_test() ->
    TS = {{2026, 1, 1}, {0, 0, 0}},
    Result = fun (UploadedMap) ->
                     maps:get(result,
                              upload_file_status_map("a.pem", UploadedMap, TS,
                                                     <<"sum">>))
             end,
    ?assertEqual(uploaded, Result(#{"a.pem" => <<"sum">>})),
    ?assertEqual(not_yet_synced, Result(#{})),
    ?assertEqual(checksum_mismatch, Result(#{"a.pem" => <<"stale">>})).

%% Every source that keeps a #crl_reload_status{} reports its time through this
%% one function - including the generated CRL, which used to hard-code
%% 'undefined' and so showed a null lastReload.time.
last_reload_map_test() ->
    TS = {{2026, 1, 1}, {0, 0, 0}},
    ?assertEqual(#{result => not_attempted, time => undefined, errors => []},
                 last_reload_map(undefined)),
    ?assertEqual(#{result => loaded, time => TS, errors => []},
                 last_reload_map(#crl_reload_status{result = loaded,
                                                    time = TS, errors = []})),
    ?assertEqual(#{result => failed, time => TS, errors => [<<"err">>]},
                 last_reload_map(#crl_reload_status{result = failed, time = TS,
                                                    errors = [<<"err">>]})),
    %% Nothing to load is not a failure, but it still says why.
    ?assertEqual(#{result => not_attempted, time => undefined,
                   errors => [?NO_OOTB_CRL_ERROR]},
                 last_reload_map(#crl_reload_status{
                                    result = not_attempted, time = undefined,
                                    errors = [?NO_OOTB_CRL_ERROR]})).

%% A local copy the last scan has no record of is still reported: it is in the
%% cache and in use, and the expiry alerts read the reported list.  A record
%% with no local copy is reported too - that is a file that failed to load,
%% and its errors are why it is there.
poll_file_records_test() ->
    Status = #crl_reload_status{result = loaded,
                                time = {{2026, 1, 1}, {0, 0, 0}},
                                errors = []},
    FS = #{"/inbox/crls/scanned.pem" => Status,
           "/inbox/crls/failed.pem"  => Status#crl_reload_status{
                                          result = failed,
                                          errors = [<<"err">>]}},
    Loaded = #{"scanned.pem" => <<"csum1">>, "orphan.pem" => <<"csum2">>},
    Records = poll_file_records(FS, Loaded),
    ?assertEqual(["failed.pem", "orphan.pem", "scanned.pem"],
                 lists:sort(maps:keys(Records))),
    %% The scan record wins for a file that has both, and the copy nothing
    %% scanned reports as not_attempted.
    ?assertEqual(Status, maps:get("scanned.pem", Records)),
    ?assertEqual(undefined, maps:get("orphan.pem", Records)),
    ?assertEqual(#{result => not_attempted, time => undefined, errors => []},
                 last_reload_map(maps:get("orphan.pem", Records))).

%% The poll directory has no file to hang its state on, so it is reported on
%% its own; without it a directory that is unreadable, or has not been created
%% yet, is indistinguishable from an empty one and the status endpoint reports
%% a clean bill of health (MB-72969).  It reports in its own vocabulary: none
%% of these values may be one of the per-file ones, which describe CRL files
%% only.
dir_report_test() ->
    TS = {{2026, 1, 1}, {0, 0, 0}},
    Report = fun (Outcome) -> dir_report("/crls", TS, Outcome) end,
    Outcomes = [readable, not_found, {unreadable, {list_dir_error, eacces}}],
    %% Common to every outcome: the directory names itself, and says when we
    %% last looked at it.
    lists:foreach(
      fun (Outcome) ->
              R = Report(Outcome),
              ?assertEqual(<<"/crls">>, maps:get(directory, R)),
              ?assertEqual(TS, maps:get(last_scan, R))
      end, Outcomes),
    %% None of the statuses may borrow the per-file vocabulary.
    ?assertEqual([], [S || O <- Outcomes,
                           S <- [maps:get(status, Report(O))],
                           lists:member(S, [active, expired, not_yet_valid,
                                            untrusted, invalid, not_loaded])]),

    %% A readable directory is healthy...
    ?assertMatch(#{status := readable, errors := []}, Report(readable)),
    %% ...one nobody has created yet is reported, but is not a failure...
    ?assertMatch(#{status := not_found, errors := []}, Report(not_found)),
    %% ...and one we cannot list is, with the reason the admin needs in order
    %% to act.
    #{status := unreadable, errors := [ErrText]} =
        Report({unreadable, {list_dir_error, eacces}}),
    ?assertNotEqual(nomatch, binary:match(ErrText, <<"eacces">>)).

%% A cached entry stops being an answer when the trusted CAs change under it,
%% and says so itself.  Verifying again must therefore happen once per change
%% to that set and not once per status read.  Probed with a CRL body that is
%% not decodable: reaching the decode shows up as a status of 'invalid', and
%% not reaching it as the cached entry surviving intact.
file_entries_test_() ->
    {setup,
     fun () -> {ok, Pid} = cb_crl_cache:start_link(), Pid end,
     fun (Pid) ->
             erlang:unlink(Pid),
             misc:terminate_and_wait(Pid, shutdown)
     end,
     fun (_) -> [fun file_entries_t/0] end}.

file_entries_t() ->
    Path = filename:join(crls_dir(), "cached.crl"),
    #{cert := CA} = public_key:pkix_test_root_cert("CA", []),
    #{cert := OtherCA} = public_key:pkix_test_root_cert("Other CA", []),
    Version = trusted_cas_version([CA]),
    Seed = fun (Entry) ->
                   cb_crl_cache:insert_file(
                     Path, [{{rdnSequence, []}, <<"not a crl">>, Entry}])
           end,
    Cached = fun (TrustedCAs) ->
                     [E] = file_entries(Path, TrustedCAs,
                                        trusted_cas_version(TrustedCAs), false),
                     maps:get(status, E)
             end,

    %% Decided against some other set of CAs, so it is no longer an answer and
    %% is verified again - which is where the undecodable body shows up.
    Seed(#{status => sentinel, cas_version => trusted_cas_version([OtherCA])}),
    ?assertEqual(invalid, Cached([CA])),

    %% That answer names the CA set it was reached against, so a second read
    %% against the same set must not look at the file at all: the sentinel it
    %% could only have overwritten is still there.
    Seed(#{status => sentinel, cas_version => Version}),
    ?assertEqual(sentinel, Cached([CA])),

    %% A different set of CAs, and it is verified once more.
    ?assertEqual(invalid, Cached([CA, OtherCA])),
    Seed(#{status => sentinel, cas_version => trusted_cas_version([CA,
                                                                   OtherCA])}),
    ?assertEqual(sentinel, Cached([CA, OtherCA])),

    %% Recalculating never trusts the cached answer.
    ?assertEqual([invalid],
                 [maps:get(status, E)
                  || E <- file_entries(Path, [CA], Version, true)]).

%% A CRL whose validity period is shorter than the configured warning window
%% (e.g. a delta CRL re-issued every 24h) must not warn for its entire life:
%% the window applied to it is capped at 1/Fraction of its validity period, so
%% it warns only once its replacement is overdue.  A Fraction of 0 disables
%% the cap.
expires_soon_test() ->
    Day = 24 * 60 * 60,
    Hour = 60 * 60,
    Warn = 3 * Day,
    Now = {{2026, 7, 15}, {0, 0, 0}},
    DT = fun (Offset) ->
                 calendar:gregorian_seconds_to_datetime(secs(Now) + Offset)
         end,
    View = fun (ThisOffset, NextOffset, Fraction) ->
                   Entry = #{issuer => <<"CN=CA">>, status => active,
                             this_update => case ThisOffset of
                                                undefined -> undefined;
                                                _ -> DT(ThisOffset)
                                            end,
                             next_update => DT(NextOffset),
                             checksum => <<"sum">>, crl_number => 1,
                             cas_version => 0},
                   current_view(Entry, Now, Warn, Fraction)
           end,
    Soon = fun (V) -> maps:get(expires_soon, V) end,

    %% A 24h delta CRL half-way through its life: inside the configured 3-day
    %% window, but healthy under the capped window (24h/4 = 6h).
    ?assertEqual(false, Soon(View(-12 * Hour, 12 * Hour, 4))),

    %% The same CRL once its daily replacement is overdue: 3h left of 24h,
    %% inside the capped 6h window.
    ?assertEqual(true, Soon(View(-21 * Hour, 3 * Hour, 4))),

    %% A long-lived CRL keeps the configured window: a 14-day validity period
    %% caps it at 3.5 days, so 2 days remaining warns as before.
    ?assertEqual(true, Soon(View(-12 * Day, 2 * Day, 4))),
    %% Without a thisUpdate the configured window applies as is.
    ?assertEqual(true, Soon(View(undefined, 2 * Day, 4))),
    %% A fraction of 0 disables the cap, so the fresh 24h delta CRL above is
    %% inside the full 3-day window and warns for its entire life.
    ?assertEqual(true, Soon(View(-12 * Hour, 12 * Hour, 0))),

    %% An unusable CRL is never also "expires soon".
    ?assertEqual(false, Soon(View(-2 * Day, -Day, 0))).

%% A status read that does not recalculate still has to notice a CRL falling
%% out of its validity window: that half of the verdict ages with the clock,
%% the rest only changes when the CRL data or the trusted CAs do.
age_entry_test() ->
    Now = {{2026, 7, 15}, {0, 0, 0}},
    Day = 24 * 60 * 60,
    Shift = fun (Secs) ->
                    calendar:gregorian_seconds_to_datetime(
                      calendar:datetime_to_gregorian_seconds(Now) + Secs)
            end,
    Entry = fun (ThisUpdate, NextUpdate, Status) ->
                    #{issuer => <<"CN=CA">>, status => Status,
                      this_update => ThisUpdate, next_update => NextUpdate,
                      checksum => <<"sum">>, crl_number => 1}
            end,
    Status = fun (E) -> maps:get(status, age_entry(E, Now)) end,

    %% In its window: the cached verdict stands, whatever it says.
    ?assertEqual(active, Status(Entry(Shift(-Day), Shift(Day), active))),
    ?assertEqual(untrusted, Status(Entry(Shift(-Day), Shift(Day), untrusted))),

    %% Out of it: time wins, matching verify_crl/3, which checks the window
    %% before the signature.
    ?assertEqual(expired, Status(Entry(Shift(-Day), Shift(-1), active))),
    ?assertEqual(expired, Status(Entry(Shift(-Day), Shift(-1), untrusted))),
    ?assertEqual(not_yet_valid,
                 Status(Entry(Shift(Day), Shift(2 * Day), active))),

    %% A CRL with no nextUpdate never expires, and one with no thisUpdate is
    %% not withheld for a start time it never declared.
    ?assertEqual(active, Status(Entry(Shift(-Day), undefined, active))),
    ?assertEqual(active, Status(Entry(undefined, Shift(Day), active))).

%% Certificates the cluster issues itself can only be checked against the CRL
%% its own CA signs, so the scope that covers them is refused while there is
%% none.  A CA older than cRLSign cannot sign one (MB-73096).
set_config_ootb_crl_test_() ->
    {foreach,
     fun fake_chronicle_kv:setup/0,
     fun (_) -> fake_chronicle_kv:teardown() end,
     [{"node_to_node cannot be enabled without the OOTB CRL",
       fun set_config_no_crl_t/0},
      {"everything else can", fun set_config_no_crl_allowed_t/0},
      {"node_to_node can be enabled with the OOTB CRL",
       fun set_config_with_crl_t/0}]}.

policy(Scope, Mode) ->
    #{policy_per_scope => #{Scope => Mode}}.

stored_policy(Scope) ->
    {ok, {Cfg, _}} = chronicle_kv:get(kv, ?CHRONICLE_KEY),
    maps:get(Scope, maps:get(policy_per_scope, Cfg)).

set_config_no_crl_t() ->
    ?assertEqual({error, no_ootb_crl},
                 set_config(policy(node_to_node, require))),
    ?assertEqual({error, no_ootb_crl},
                 set_config(policy(node_to_node, permissive))),
    %% Nothing was written
    ?assertEqual({error, not_found}, chronicle_kv:get(kv, ?CHRONICLE_KEY)).

set_config_no_crl_allowed_t() ->
    %% Another scope does not need the OOTB CRL: internal client certs are
    %% checked under node_to_node whichever listener they arrive on
    ?assertEqual(ok, set_config(policy(client_auth, require))),
    ?assertEqual(require, stored_policy(client_auth)),
    %% ... and disabling stays possible in any state
    ?assertEqual(ok, set_config(policy(node_to_node, disabled))),
    ?assertEqual(disabled, stored_policy(node_to_node)),
    %% ... as do settings that are not policies
    ?assertEqual(ok, set_config(#{check_intermediate_certs => true})).

set_config_with_crl_t() ->
    fake_chronicle_kv:update_snapshot(ootb_crl, <<"crl">>),
    ?assertEqual(ok, set_config(policy(node_to_node, require))),
    ?assertEqual(require, stored_policy(node_to_node)).

%% An upload that could not be written locally must not destroy the file it
%% replaced: every node still holds that one, and clearing the key makes them
%% all delete it.
rollback_uploaded_file_test_() ->
    {foreach,
     fun () ->
             fake_chronicle_kv:setup(),
             meck:new(ns_config, [passthrough]),
             meck:expect(ns_config, read_key_fast, fun (_, Def) -> Def end),
             meck:expect(ns_config, set, fun (_, _) -> ok end),
             meck:new(cb_crl_cache, [passthrough]),
             meck:expect(cb_crl_cache, remove_file, fun (_) -> ok end)
     end,
     fun (_) ->
             meck:unload(cb_crl_cache),
             meck:unload(ns_config),
             fake_chronicle_kv:teardown()
     end,
     [{"the replaced file is put back", fun rollback_restores_replaced_t/0},
      {"a file that was new is dropped", fun rollback_drops_new_t/0},
      {"an entry already replaced is left alone",
       fun rollback_skips_superseded_t/0}]}.

rollback_file_info(Checksum) ->
    #{checksum => Checksum,
      upload_timestamp => {{2026, 1, 1}, {0, 0, 0}},
      entries => []}.

rollback_drops_new_t() ->
    New = rollback_file_info(<<"new">>),
    fake_chronicle_kv:update_snapshot(?CRL_FILES_KEY, #{<<"a.pem">> => New}),
    ?assertEqual(ok, rollback_uploaded_file("a.pem", New, error)),
    ?assertEqual(#{}, get_crl_files_metadata()).

rollback_restores_replaced_t() ->
    Old = rollback_file_info(<<"old">>),
    New = rollback_file_info(<<"new">>),
    fake_chronicle_kv:update_snapshot(?CRL_FILES_KEY, #{<<"a.pem">> => New}),
    ?assertEqual(ok, rollback_uploaded_file("a.pem", New, {ok, Old})),
    ?assertEqual(#{<<"a.pem">> => Old}, get_crl_files_metadata()).

rollback_skips_superseded_t() ->
    Old = rollback_file_info(<<"old">>),
    New = rollback_file_info(<<"new">>),
    Other = rollback_file_info(<<"other">>),
    fake_chronicle_kv:update_snapshot(?CRL_FILES_KEY, #{<<"a.pem">> => Other}),
    ?assertEqual(ok, rollback_uploaded_file("a.pem", New, {ok, Old})),
    ?assertEqual(#{<<"a.pem">> => Other}, get_crl_files_metadata()).

%% Kind is {IDP, IsDelta}: what the CRL's DER says besides the fields of the
%% entry.  The DER is not signed; nothing here verifies it.
test_entry(CN, {IDP, IsDelta}, Num, ThisUpdate) ->
    Issuer = {rdnSequence, [[#'AttributeTypeAndValue'{
                                type = ?'id-at-commonName',
                                value = {utf8String, CN}}]]},
    Alg = #'AlgorithmIdentifier'{algorithm = ?'sha256WithRSAEncryption',
                                 parameters = asn1_NOVALUE},
    Exts = [#'Extension'{extnID = ?'id-ce-issuingDistributionPoint',
                         critical = true, extnValue = IDP}
            || IDP =/= undefined] ++
           [#'Extension'{extnID = ?'id-ce-deltaCRLIndicator',
                         critical = true, extnValue = <<2, 1, 1>>}
            || IsDelta],
    TBS = #'TBSCertList'{version = v2, signature = Alg, issuer = Issuer,
                         thisUpdate = {utcTime, "261207220000Z"},
                         nextUpdate = asn1_NOVALUE,
                         revokedCertificates = asn1_NOVALUE,
                         crlExtensions = case Exts of
                                             [] -> asn1_NOVALUE;
                                             _  -> Exts
                                         end},
    Der = public_key:der_encode('CertificateList',
                                #'CertificateList'{tbsCertList = TBS,
                                                   signatureAlgorithm = Alg,
                                                   signature = <<0>>}),
    #entry_result{result = ok, issuer = Issuer, der = Der,
                  this_update = ThisUpdate, next_update = undefined,
                  crl_number = Num}.

is_older_test() ->
    T1 = {{2026, 12, 7}, {22, 31, 0}},
    T2 = {{2026, 12, 7}, {22, 56, 0}},
    E = fun (Num, TU) -> test_entry(<<"CA">>, {undefined, false}, Num, TU) end,
    ?assert(is_older(E(1, T1), E(2, T2))),
    ?assertNot(is_older(E(2, T2), E(1, T1))),
    %% The number wins over thisUpdate, whichever way they disagree.
    ?assertNot(is_older(E(2, T1), E(1, T2))),
    ?assert(is_older(E(1, T2), E(2, T1))),
    %% thisUpdate decides when the numbers can't.
    ?assert(is_older(E(5, T1), E(5, T2))),
    ?assertNot(is_older(E(5, T1), E(5, T1))),
    ?assert(is_older(E(undefined, T1), E(2, T2))),
    ?assert(is_older(E(1, T1), E(undefined, T2))),
    ?assertNot(is_older(E(undefined, T2), E(undefined, T1))),
    %% A CRL with nothing to compare by loses to one with something.
    ?assert(is_older(E(undefined, undefined), E(2, T2))),
    ?assertNot(is_older(E(2, T2), E(undefined, undefined))),
    ?assert(is_older(E(5, undefined), E(5, T1))),
    ?assertNot(is_older(E(5, T1), E(5, undefined))),
    ?assertNot(is_older(E(undefined, undefined), E(undefined, undefined))).

check_replaces_test() ->
    T = {{2026, 12, 7}, {22, 0, 0}},
    Full = {undefined, false},
    Delta = {undefined, true},
    PartA = {<<"idp-a">>, false},
    PartB = {<<"idp-b">>, false},
    E = fun (Kind, Num) -> test_entry(<<"CA">>, Kind, Num, T) end,
    Check = fun (Cached, New) ->
                    case check_replaces(Cached, New) of
                        ok -> ok;
                        {error, {Reason, Cached0, New}} ->
                            [Cached0] = Cached,
                            Reason
                    end
            end,
    %% Nothing loaded from the URL yet.
    ?assertEqual(ok, Check([], E(Full, 1))),
    ?assertEqual(ok, Check([E(Full, 1)], E(Full, 2))),
    ?assertEqual(ok, Check([E(Full, 2)], E(Full, 2))),
    ?assertEqual(older_crl, Check([E(Full, 2)], E(Full, 1))),
    ?assertEqual(ok, Check([E(PartA, 7)], E(PartA, 8))),
    %% Another of the CA's CRLs, whatever its number: another partition, or
    %% a delta in place of the base.
    ?assertEqual(crl_changed, Check([E(PartA, 7)], E(PartB, 300))),
    ?assertEqual(crl_changed, Check([E(Full, 100)], E(Delta, 105))),
    ?assertEqual(crl_changed, Check([E(Full, 100)], E(PartA, 101))),
    %% Another CA's CRL.
    ?assertEqual(crl_changed, Check([test_entry(<<"CA1">>, Full, 1, T)],
                                    test_entry(<<"CA2">>, Full, 2, T))).

url_crl_error_text_test() ->
    T1 = {{2026, 12, 7}, {22, 31, 0}},
    T2 = {{2026, 12, 7}, {22, 56, 0}},
    Cached = test_entry(<<"CA">>, {undefined, false}, 2, T2),
    New = test_entry(<<"CA">>, {undefined, false}, undefined, T1),
    Has = fun (Text, S) -> binary:match(Text, S) =/= nomatch end,
    [Older] = format_load_errors({older_crl, Cached, New}),
    ?assert(Has(Older, <<"older than the CRL in use">>)),
    ?assert(Has(Older, <<"CRL Number none">>)),
    ?assert(Has(Older, <<"CRL Number 2">>)),
    ?assert(Has(Older, <<"remove the URL">>)),
    [Changed] = format_load_errors({crl_changed, Cached, New}),
    ?assert(Has(Changed, <<"not a later issue of the CRL in use">>)),
    ?assert(Has(Changed, <<"remove the URL">>)).

-endif.

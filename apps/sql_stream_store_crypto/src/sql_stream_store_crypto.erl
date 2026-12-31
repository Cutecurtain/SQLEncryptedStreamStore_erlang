%%%-------------------------------------------------------------------
%% @doc Application API for the crypto wrapper.
%%
%% Start the store you already use, start a key adapter, then wrap.
%% This module does not open a database. `ensure_schema/1` creates the
%% key table only. It does not create `streams`.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto).

-export([
    start/2,
    stop/1,
    start_link/2,
    ensure_schema/1,
    crypto_shred/2,
    crypto_shred_internal/2,
    bind_stream/3,
    ensure_group/2,
    crypto_shred_group/2,
    migrate_keys/1,
    rotate_keys/1,
    enable_strict/1
]).

-behaviour(application).

start(_StartType, _StartArgs) ->
    sql_stream_store_crypto_sup:start_link().

stop(_State) ->
    ok.

%% The pool owns the process. This returns the store handle.
-spec start_link(sql_stream_store:store(), map()) ->
    {ok, sql_stream_store:store()} | {error, term()}.
start_link(EventStore, Opts) ->
    case sql_stream_store_lifecycle:start_linked(
        sql_stream_store_crypto,
        sql_stream_store_crypto_store_sup,
        [EventStore, Opts]
    ) of
        {ok, Pid} ->
            {ok, sql_stream_store:store(sql_stream_store_crypto_store, Pid)};
        {error, _} = Error ->
            Error
    end.

-spec ensure_schema(sql_stream_store:store()) -> ok | {error, term()}.
ensure_schema(Store) ->
    sql_stream_store_crypto_store:ensure_schema(Store).

-spec crypto_shred(sql_stream_store:store(), binary()) -> ok | {error, term()}.
crypto_shred(Store, StreamId) ->
    sql_stream_store_crypto_store:crypto_shred(Store, StreamId).

-spec crypto_shred_internal(sql_stream_store:store(), integer()) -> ok | {error, term()}.
crypto_shred_internal(Store, IdInternal) ->
    sql_stream_store_crypto_store:crypto_shred_internal(Store, IdInternal).

-spec bind_stream(sql_stream_store:store(), binary(), binary()) -> ok | {error, term()}.
bind_stream(Store, StreamId, GroupId) ->
    sql_stream_store_crypto_store:bind_stream(Store, StreamId, GroupId).

-spec ensure_group(sql_stream_store:store(), binary()) -> ok | {error, term()}.
ensure_group(Store, GroupId) ->
    sql_stream_store_crypto_store:ensure_group(Store, GroupId).

-spec crypto_shred_group(sql_stream_store:store(), binary()) -> ok | {error, term()}.
crypto_shred_group(Store, GroupId) ->
    sql_stream_store_crypto_store:crypto_shred_group(Store, GroupId).

-spec migrate_keys(sql_stream_store:store()) -> {ok, map()} | {error, term()}.
migrate_keys(Store) ->
    sql_stream_store_crypto_store:migrate_keys(Store).

-spec rotate_keys(sql_stream_store:store()) -> {ok, map()} | {error, term()}.
rotate_keys(Store) ->
    sql_stream_store_crypto_store:rotate_keys(Store).

-spec enable_strict(sql_stream_store:store()) -> ok | {error, term()}.
enable_strict(Store) ->
    sql_stream_store_crypto_store:enable_strict(Store).

%%%-------------------------------------------------------------------
%% @doc ETS key adapter for tests and for a client that cannot open SQL.
%%
%% `exec/3` and `exec_script/2` are the behaviour. The machine does not
%% use them. Keys live only in this table. There is no DEK cache above
%% this module, and this module does not keep a key after `delete_*`.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_keys_memory).

-behaviour(sql_stream_store_crypto_keys).

-export([
    start_link/0,
    start_link/1,
    ensure_schema/1,
    insert_new/3,
    insert_row/5,
    update_row/5,
    list_rows/1,
    select/2,
    link_internal/2,
    delete_original/2,
    delete_internal/2,
    count/1,
    exec/3,
    exec_script/2
]).

-define(ALG, <<"AES-256-GCM">>).

-spec start_link() -> {ok, {keys, module(), ets:tid()}}.
start_link() ->
    start_link(#{}).

-spec start_link(map()) -> {ok, {keys, module(), ets:tid()}}.
start_link(_Opts) ->
    Tab = ets:new(?MODULE, [set, public, {read_concurrency, true}]),
    {ok, {keys, ?MODULE, Tab}}.

-spec ensure_schema(ets:tid()) -> ok.
ensure_schema(_Tab) ->
    ok.

%% `duplicate` is the unique-violation atom. A lost race selects.
-spec insert_new(ets:tid(), binary(), binary()) -> ok | duplicate.
insert_new(Tab, Id, Key) when is_binary(Id), is_binary(Key) ->
    insert_row(Tab, Id, Key, ?ALG, false).

-spec insert_row(ets:tid(), binary(), binary(), binary(), boolean()) -> ok | duplicate.
insert_row(Tab, Id, Key, Alg, Wrapped)
    when is_binary(Id), is_binary(Key), is_binary(Alg), is_boolean(Wrapped) ->
    Row = {Id, Key, Alg, Wrapped, undefined},
    case ets:insert_new(Tab, Row) of
        true ->
            ok;
        false ->
            duplicate
    end.

-spec update_row(ets:tid(), binary(), binary(), binary(), boolean()) -> ok.
update_row(Tab, Id, Key, Alg, Wrapped)
    when is_binary(Id), is_binary(Key), is_binary(Alg), is_boolean(Wrapped) ->
    case ets:lookup(Tab, Id) of
        [{Id, _Old, _Alg, _Wrapped, Internal}] ->
            ets:insert(Tab, {Id, Key, Alg, Wrapped, Internal}),
            ok;
        [] ->
            ok
    end.

-spec list_rows(ets:tid()) -> {ok, [[binary() | boolean()]]}.
list_rows(Tab) ->
    Rows = ets:tab2list(Tab),
    {ok, [[Id, Key, Alg, Wrapped] || {Id, Key, Alg, Wrapped, _Internal} <- Rows]}.

%% `{ok, []}` is no row. This module does not return `shredded`.
-spec select(ets:tid(), binary()) -> {ok, [[binary() | boolean()]]}.
select(Tab, Id) when is_binary(Id) ->
    case ets:lookup(Tab, Id) of
        [] ->
            {ok, []};
        [{Id, Key, Alg, Wrapped, _Internal}] ->
            {ok, [[Key, Alg, Wrapped]]}
    end.

-spec link_internal(ets:tid(), binary()) -> ok.
link_internal(_Tab, Id) when is_binary(Id) ->
    ok.

-spec delete_original(ets:tid(), binary()) -> ok.
delete_original(Tab, Id) when is_binary(Id) ->
    ets:delete(Tab, Id),
    ok.

-spec delete_internal(ets:tid(), integer()) -> ok.
delete_internal(Tab, Id) when is_integer(Id) ->
    ets:match_delete(Tab, {'_', '_', '_', '_', Id}),
    ok.

-spec count(ets:tid()) -> non_neg_integer().
count(Tab) ->
    ets:info(Tab, size).

%% No-op path. The machine calls the functions above for this module.
-spec exec(ets:tid(), binary(), [sql_stream_store_crypto_keys:param()]) -> {ok, []}.
exec(_Tab, _Sql, _Params) ->
    {ok, []}.

-spec exec_script(ets:tid(), binary()) -> ok.
exec_script(_Tab, _Sql) ->
    ok.

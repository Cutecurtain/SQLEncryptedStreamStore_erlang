%%%-------------------------------------------------------------------
%% @doc sql_stream_store_crypto top level supervisor.
%%
%% `one_for_one`. The store pool is `simple_one_for_one` and its
%% template lists `sql_stream_store_crypto_store`. Starting this
%% application does not open a store. The inner store is the caller's.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_sup).

-behaviour(supervisor).

-export([start_link/0, init/1, start_pool/0]).

-define(SERVER, ?MODULE).
-define(STORE_SUP, sql_stream_store_crypto_store_sup).

start_link() ->
    supervisor:start_link({local, ?SERVER}, ?MODULE, app).

start_pool() ->
    supervisor:start_link({local, ?STORE_SUP}, ?MODULE, store).

init(app) ->
    ok = sql_stream_store_lifecycle:ensure_table(sql_stream_store_crypto_store:disposed_table()),
    Flags = #{strategy => one_for_one, intensity => 10, period => 10},
    Child = #{
        id => ?STORE_SUP,
        start => {?MODULE, start_pool, []},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [?MODULE]
    },
    {ok, {Flags, [Child]}};
init(store) ->
    Flags = #{strategy => simple_one_for_one, intensity => 10, period => 10},
    Child = #{
        id => sql_stream_store_crypto_store,
        start => {sql_stream_store_crypto_store, start_link, []},
        restart => temporary,
        shutdown => 5000,
        type => worker,
        modules => [sql_stream_store_crypto_store]
    },
    {ok, {Flags, [Child]}}.

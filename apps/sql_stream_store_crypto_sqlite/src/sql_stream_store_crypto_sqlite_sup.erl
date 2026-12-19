%%%-------------------------------------------------------------------
%% @doc sql_stream_store_crypto_sqlite top level supervisor.
%%
%% `one_for_one`. The adapter pool is `simple_one_for_one` and its
%% template lists `sql_stream_store_crypto_sqlite`. Starting this
%% application does not open a database.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_sqlite_sup).

-behaviour(supervisor).

-export([start_link/0, init/1, start_pool/0]).

-define(SERVER, ?MODULE).
-define(POOL, sql_stream_store_crypto_sqlite_pool).

start_link() ->
    supervisor:start_link({local, ?SERVER}, ?MODULE, app).

start_pool() ->
    supervisor:start_link({local, ?POOL}, ?MODULE, pool).

init(app) ->
    Flags = #{strategy => one_for_one, intensity => 10, period => 10},
    Child = #{
        id => ?POOL,
        start => {?MODULE, start_pool, []},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [?MODULE]
    },
    {ok, {Flags, [Child]}};
init(pool) ->
    Flags = #{strategy => simple_one_for_one, intensity => 10, period => 10},
    Child = #{
        id => sql_stream_store_crypto_sqlite,
        start => {sql_stream_store_crypto_sqlite, start, []},
        restart => temporary,
        shutdown => 5000,
        type => worker,
        modules => [sql_stream_store_crypto_sqlite]
    },
    {ok, {Flags, [Child]}}.

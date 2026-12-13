%%%-------------------------------------------------------------------
%% @doc Empty supervisor. Store and key-adapter processes are started
%% by the caller, not by this application.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_sup).

-behaviour(supervisor).

-export([start_link/0, init/1]).

start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    {ok, {#{strategy => one_for_all, intensity => 0, period => 1}, []}}.

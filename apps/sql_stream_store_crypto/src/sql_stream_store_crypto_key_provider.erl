%%%-------------------------------------------------------------------
%% @doc Behaviour for wrapping and unwrapping 32-byte keys.
%%
%% The master key stays outside the database. A local provider holds
%% key bytes in the process. A later KMS adapter implements the same
%% callbacks. This module does not store keys and does not talk SQL.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_key_provider).

-callback wrap(term(), binary(), binary()) -> {ok, binary()} | {error, term()}.
-callback unwrap(term(), binary(), binary()) -> {ok, binary()} | {error, term()}.
-callback current_kid(term()) -> binary().

-export_type([provider/0]).

-type provider() :: {provider, module(), term()}.

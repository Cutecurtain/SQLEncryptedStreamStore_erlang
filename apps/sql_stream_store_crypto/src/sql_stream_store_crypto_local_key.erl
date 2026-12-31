%%%-------------------------------------------------------------------
%% @doc Local key provider. Holds master key bytes in the returned state.
%%
%% For development, and for a process that was given the master key.
%% Not a KMS. `previous` keeps older kids so unwrap still works during
%% rotation. Wrap always uses `kid`.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_local_key).

-behaviour(sql_stream_store_crypto_key_provider).

-export([
    start_link/1,
    wrap/3,
    unwrap/3,
    current_kid/1
]).

-spec start_link(map()) ->
    {ok, sql_stream_store_crypto_key_provider:provider()} | {error, term()}.
start_link(#{kid := Kid, key := Key} = Opts)
    when is_binary(Kid), is_binary(Key), byte_size(Key) =:= 32 ->
    case previous(maps:get(previous, Opts, [])) of
        {ok, Prev} ->
            {ok, {provider, ?MODULE, #{kid => Kid, key => Key, previous => Prev}}};
        {error, _} = Error ->
            Error
    end;
start_link(Opts) ->
    {error, {bad_options, Opts}}.

-spec wrap(map(), binary(), binary()) -> {ok, binary()} | {error, term()}.
wrap(#{kid := Kid, key := Key}, Plain, Aad)
    when is_binary(Plain), byte_size(Plain) =:= 32, is_binary(Aad) ->
    sql_stream_store_crypto_wrap:encode(Key, Plain, Aad, Kid, undefined);
wrap(_State, _Plain, _Aad) ->
    {error, badarg}.

-spec unwrap(map(), binary(), binary()) -> {ok, binary()} | {error, term()}.
unwrap(State, Blob, Aad) when is_map(State), is_binary(Blob), is_binary(Aad) ->
    case sql_stream_store_crypto_wrap:decode(Blob) of
        {ok, Parts} ->
            open_with(keys(State), Parts, Aad);
        {error, _} = Error ->
            Error
    end;
unwrap(_State, _Blob, _Aad) ->
    {error, badarg}.

-spec current_kid(map()) -> binary().
current_kid(#{kid := Kid}) ->
    Kid.

previous(List) when is_list(List) ->
    previous(List, []);
previous(_) ->
    {error, {bad_options, previous}}.

previous([], Acc) ->
    {ok, lists:reverse(Acc)};
previous([{Kid, Key} | Rest], Acc)
    when is_binary(Kid), is_binary(Key), byte_size(Key) =:= 32 ->
    previous(Rest, [{Kid, Key} | Acc]);
previous([Other | _], _Acc) ->
    {error, {bad_options, {previous, Other}}}.

keys(#{kid := Kid, key := Key, previous := Prev}) ->
    [{Kid, Key} | Prev].

open_with([], _Parts, _Aad) ->
    {error, decrypt_failed};
open_with([{_Kid, Key} | Rest], #{nonce := Nonce, cipher := Cipher, tag := Tag} = Parts, Aad) ->
    try crypto:crypto_one_time_aead(aes_256_gcm, Key, Nonce, Cipher, Aad, Tag, false) of
        Plain when is_binary(Plain), byte_size(Plain) =:= 32 ->
            {ok, Plain};
        _ ->
            open_with(Rest, Parts, Aad)
    catch
        _:_ ->
            open_with(Rest, Parts, Aad)
    end.

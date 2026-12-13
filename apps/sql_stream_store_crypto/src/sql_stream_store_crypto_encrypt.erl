%%%-------------------------------------------------------------------
%% @doc AES-256-GCM envelope v1.
%%
%% Encode with OTP `json`. Decode by parsing. Key order is not part of
%% the format. Standard base64, not base64url. A non-envelope is
%% returned unchanged so legacy plaintext can pass through.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_encrypt).

-export([
    encrypt/3,
    decrypt/3,
    is_envelope/1
]).

-define(ALG, <<"AES-256-GCM">>).

-spec encrypt(binary(), binary(), binary()) -> {ok, binary()} | {error, term()}.
encrypt(Key, Plain, Aad)
    when is_binary(Key), byte_size(Key) =:= 32, is_binary(Plain), is_binary(Aad) ->
    Nonce = crypto:strong_rand_bytes(12),
    {Cipher, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Key, Nonce, Plain, Aad, true),
    case {byte_size(Nonce), byte_size(Tag)} of
        {12, 16} ->
            Envelope = #{
                <<"v">> => 1,
                <<"alg">> => ?ALG,
                <<"n">> => base64:encode(Nonce),
                <<"c">> => base64:encode(Cipher),
                <<"t">> => base64:encode(Tag)
            },
            {ok, iolist_to_binary(json:encode(Envelope))};
        _ ->
            {error, encrypt_failed}
    end;
encrypt(_Key, _Plain, _Aad) ->
    {error, badarg}.

%% A non-envelope, including invalid JSON, is `{ok, Data}`. An envelope
%% that does not authenticate is `{error, decrypt_failed}`.
-spec decrypt(binary(), binary(), binary()) -> {ok, binary()} | {error, decrypt_failed | badarg}.
decrypt(Key, Data, Aad) when is_binary(Key), is_binary(Data), is_binary(Aad) ->
    case envelope(Data) of
        false ->
            {ok, Data};
        {ok, Nonce, Cipher, Tag} ->
            open(Key, Nonce, Cipher, Tag, Aad)
    end;
decrypt(_Key, _Data, _Aad) ->
    {error, badarg}.

-spec is_envelope(term()) -> boolean().
is_envelope(Data) when is_binary(Data) ->
    envelope(Data) =/= false;
is_envelope(_Data) ->
    false.

envelope(Data) ->
    try json:decode(Data) of
        #{
            <<"v">> := 1,
            <<"alg">> := ?ALG,
            <<"n">> := Nonce,
            <<"c">> := Cipher,
            <<"t">> := Tag
        } when is_binary(Nonce), is_binary(Cipher), is_binary(Tag) ->
            decode_parts(Nonce, Cipher, Tag);
        _ ->
            false
    catch
        _:_ ->
            false
    end.

decode_parts(NonceB64, CipherB64, TagB64) ->
    try
        Nonce = base64:decode(NonceB64),
        Cipher = base64:decode(CipherB64),
        Tag = base64:decode(TagB64),
        case {byte_size(Nonce), byte_size(Tag)} of
            {12, 16} ->
                {ok, Nonce, Cipher, Tag};
            _ ->
                false
        end
    catch
        _:_ ->
            false
    end.

open(Key, Nonce, Cipher, Tag, Aad) ->
    try crypto:crypto_one_time_aead(aes_256_gcm, Key, Nonce, Cipher, Aad, Tag, false) of
        error ->
            {error, decrypt_failed};
        Plain when is_binary(Plain) ->
            {ok, Plain};
        _ ->
            {error, decrypt_failed}
    catch
        _:_ ->
            {error, decrypt_failed}
    end.

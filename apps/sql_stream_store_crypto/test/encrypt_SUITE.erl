%%%-------------------------------------------------------------------
%% @doc Envelope tests. No database.
%% @end
%%%-------------------------------------------------------------------

-module(encrypt_SUITE).

-include_lib("common_test/include/ct.hrl").

-export([
    all/0,
    round_trip/1,
    envelope_fields/1,
    flipped_ciphertext_byte_fails/1,
    flipped_tag_fails/1,
    wrong_key_fails/1,
    aad_mismatch_fails/1,
    reencoded_json_different_key_order_decrypts/1,
    non_envelope_json_unchanged/1
]).

all() ->
    [
        round_trip,
        envelope_fields,
        flipped_ciphertext_byte_fails,
        flipped_tag_fails,
        wrong_key_fails,
        aad_mismatch_fails,
        reencoded_json_different_key_order_decrypts,
        non_envelope_json_unchanged
    ].

round_trip(_Config) ->
    Key = key(),
    Plain = <<"{\"data\":\"round-trip\"}">>,
    Aad = <<"stream", 0, "message", 0, "json_data">>,
    {ok, Envelope} = sql_stream_store_crypto_encrypt:encrypt(Key, Plain, Aad),
    {ok, Plain} = sql_stream_store_crypto_encrypt:decrypt(Key, Envelope, Aad).

envelope_fields(_Config) ->
    Key = key(),
    Plain = <<"PLAINTEXT-MARKER-envelope-fields">>,
    {ok, Envelope} = sql_stream_store_crypto_encrypt:encrypt(Key, Plain, <<>>),
    Map = json:decode(Envelope),
    1 = maps:get(<<"v">>, Map),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map),
    Nonce = base64:decode(maps:get(<<"n">>, Map)),
    Cipher = base64:decode(maps:get(<<"c">>, Map)),
    Tag = base64:decode(maps:get(<<"t">>, Map)),
    12 = byte_size(Nonce),
    16 = byte_size(Tag),
    true = Cipher =/= Plain,
    nomatch = binary:match(Envelope, Plain),
    true = sql_stream_store_crypto_encrypt:is_envelope(Envelope).

flipped_ciphertext_byte_fails(_Config) ->
    {Key, Envelope, Aad} = sealed(<<"flip-cipher">>),
    Tampered = rewrite(Envelope, <<"c">>, fun flip/1),
    {error, decrypt_failed} = sql_stream_store_crypto_encrypt:decrypt(Key, Tampered, Aad).

flipped_tag_fails(_Config) ->
    {Key, Envelope, Aad} = sealed(<<"flip-tag">>),
    Tampered = rewrite(Envelope, <<"t">>, fun flip/1),
    {error, decrypt_failed} = sql_stream_store_crypto_encrypt:decrypt(Key, Tampered, Aad).

wrong_key_fails(_Config) ->
    {Key, Envelope, Aad} = sealed(<<"wrong-key">>),
    Other = crypto:strong_rand_bytes(32),
    true = Other =/= Key,
    {error, decrypt_failed} = sql_stream_store_crypto_encrypt:decrypt(Other, Envelope, Aad).

aad_mismatch_fails(_Config) ->
    Key = key(),
    Plain = <<"aad-bound">>,
    {ok, Envelope} = sql_stream_store_crypto_encrypt:encrypt(Key, Plain, <<"aad-on">>),
    {error, decrypt_failed} = sql_stream_store_crypto_encrypt:decrypt(Key, Envelope, <<"aad-other">>),
    {error, decrypt_failed} = sql_stream_store_crypto_encrypt:decrypt(Key, Envelope, <<>>),
    {ok, Plain} = sql_stream_store_crypto_encrypt:decrypt(Key, Envelope, <<"aad-on">>).

reencoded_json_different_key_order_decrypts(_Config) ->
    Key = key(),
    Plain = <<"reordered">>,
    Aad = <<"bound">>,
    {ok, Envelope} = sql_stream_store_crypto_encrypt:encrypt(Key, Plain, Aad),
    #{
        <<"v">> := V,
        <<"alg">> := Alg,
        <<"n">> := Nonce,
        <<"c">> := Cipher,
        <<"t">> := Tag
    } = json:decode(Envelope),
    Reordered = iolist_to_binary([
        <<"{\"t\":">>, json:encode(Tag),
        <<",\"c\":">>, json:encode(Cipher),
        <<",\"n\":">>, json:encode(Nonce),
        <<",\"alg\":">>, json:encode(Alg),
        <<",\"v\":">>, json:encode(V),
        <<"}">>
    ]),
    true = Reordered =/= Envelope,
    {ok, Plain} = sql_stream_store_crypto_encrypt:decrypt(Key, Reordered, Aad).

non_envelope_json_unchanged(_Config) ->
    Key = key(),
    Plain = <<"{\"hello\":1}">>,
    {ok, Plain} = sql_stream_store_crypto_encrypt:decrypt(Key, Plain, <<"aad">>),
    false = sql_stream_store_crypto_encrypt:is_envelope(Plain),
    false = sql_stream_store_crypto_encrypt:is_envelope(<<"not json">>),
    {ok, <<"not json">>} = sql_stream_store_crypto_encrypt:decrypt(Key, <<"not json">>, <<>>).

key() ->
    crypto:strong_rand_bytes(32).

sealed(Plain) ->
    Key = key(),
    Aad = <<"suite-aad">>,
    {ok, Envelope} = sql_stream_store_crypto_encrypt:encrypt(Key, Plain, Aad),
    {Key, Envelope, Aad}.

rewrite(Envelope, Field, Fun) ->
    Map = json:decode(Envelope),
    Updated = maps:put(Field, base64:encode(Fun(base64:decode(maps:get(Field, Map)))), Map),
    iolist_to_binary(json:encode(Updated)).

flip(<<Byte, Rest/binary>>) ->
    <<(Byte bxor 16#FF), Rest/binary>>.

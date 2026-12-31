%%%-------------------------------------------------------------------
%% @doc Wrap envelope for a 32-byte key.
%%
%% JSON object, OTP `json`, standard base64. Key order is not part of
%% the format. This is not the payload envelope. Payload `v=1` /
%% `AES-256-GCM` stays in `sql_stream_store_crypto_encrypt`.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_wrap).

-export([
    encode/5,
    decode/1,
    is_wrap/1,
    dek_aad/1,
    dek_aad/2,
    kek_aad/1
]).

-define(WRAP, <<"AES-256-GCM">>).

-spec encode(binary(), binary(), binary(), binary(), binary() | undefined) ->
    {ok, binary()} | {error, term()}.
encode(Key, Plain, Aad, Kid, Group)
    when is_binary(Key), byte_size(Key) =:= 32, is_binary(Plain), byte_size(Plain) =:= 32,
         is_binary(Aad), is_binary(Kid) ->
    Nonce = crypto:strong_rand_bytes(12),
    {Cipher, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Key, Nonce, Plain, Aad, true),
    case {byte_size(Nonce), byte_size(Tag)} of
        {12, 16} ->
            Map0 = #{
                <<"v">> => 1,
                <<"wrap">> => ?WRAP,
                <<"kid">> => Kid,
                <<"n">> => base64:encode(Nonce),
                <<"c">> => base64:encode(Cipher),
                <<"t">> => base64:encode(Tag)
            },
            Map = case Group of
                undefined ->
                    Map0;
                GroupId when is_binary(GroupId) ->
                    Map0#{<<"g">> => GroupId}
            end,
            {ok, iolist_to_binary(json:encode(Map))};
        _ ->
            {error, wrap_failed}
    end;
encode(_Key, _Plain, _Aad, _Kid, _Group) ->
    {error, badarg}.

-spec decode(binary()) ->
    {ok, #{nonce := binary(), cipher := binary(), tag := binary(),
           kid := binary(), group := binary() | undefined}}
    | {error, bad_wrap}.
decode(Bin) when is_binary(Bin) ->
    try json:decode(Bin) of
        Map when is_map(Map) ->
            decode_map(Map);
        _ ->
            {error, bad_wrap}
    catch
        _:_ ->
            {error, bad_wrap}
    end;
decode(_) ->
    {error, bad_wrap}.

-spec is_wrap(term()) -> boolean().
is_wrap(Bin) when is_binary(Bin) ->
    case decode(Bin) of
        {ok, _} ->
            true;
        {error, bad_wrap} ->
            false
    end;
is_wrap(_) ->
    false.

-spec dek_aad(binary()) -> binary().
dek_aad(StreamId) when is_binary(StreamId) ->
    <<"dek:", StreamId/binary>>.

-spec dek_aad(binary(), binary()) -> binary().
dek_aad(StreamId, GroupId) when is_binary(StreamId), is_binary(GroupId) ->
    <<"dek:", StreamId/binary, 0, GroupId/binary>>.

-spec kek_aad(binary()) -> binary().
kek_aad(GroupId) when is_binary(GroupId) ->
    <<"kek:", GroupId/binary>>.

decode_map(#{
    <<"v">> := 1,
    <<"wrap">> := ?WRAP,
    <<"kid">> := Kid,
    <<"n">> := Nonce,
    <<"c">> := Cipher,
    <<"t">> := Tag
} = Map) when is_binary(Kid), is_binary(Nonce), is_binary(Cipher), is_binary(Tag) ->
    Group = maps:get(<<"g">>, Map, undefined),
    case Group =:= undefined orelse is_binary(Group) of
        false ->
            {error, bad_wrap};
        true ->
            decode_parts(Nonce, Cipher, Tag, Kid, Group)
    end;
decode_map(_) ->
    {error, bad_wrap}.

decode_parts(NonceB64, CipherB64, TagB64, Kid, Group) ->
    try
        Nonce = base64:decode(NonceB64),
        Cipher = base64:decode(CipherB64),
        Tag = base64:decode(TagB64),
        case {byte_size(Nonce), byte_size(Tag), byte_size(Cipher)} of
            {12, 16, 32} ->
                {ok, #{
                    nonce => Nonce,
                    cipher => Cipher,
                    tag => Tag,
                    kid => Kid,
                    group => Group
                }};
            _ ->
                {error, bad_wrap}
        end
    catch
        _:_ ->
            {error, bad_wrap}
    end.

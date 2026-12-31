%%%-------------------------------------------------------------------
%% @doc Wrapper tests against a fake store and the memory key adapter.
%% No Docker.
%% @end
%%%-------------------------------------------------------------------

-module(wrapper_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    append_then_read_returns_plaintext/1,
    unwrapped_read_is_envelope/1,
    type_remains_plaintext/1,
    metadata_encrypted_by_default/1,
    metadata_plaintext_when_disabled/1,
    shred_stream_read_is_error/1,
    shred_read_all_redacts_and_does_not_error/1,
    messages_remain_after_shred/1,
    subscription_receives_plaintext/1,
    prefetch_false_get_json_data_decrypts/1,
    read_next_decrypts/1,
    set_stream_metadata_body_is_not_an_envelope/1,
    concurrent_first_append_one_key/1,
    append_after_shred_old_event_unreadable_new_event_readable/1,
    delete_stream_removes_key/1,
    legacy_plaintext_passes_through/1,
    tamper_is_decrypt_failed_not_shredded/1
]).

all() ->
    [
        append_then_read_returns_plaintext,
        unwrapped_read_is_envelope,
        type_remains_plaintext,
        metadata_encrypted_by_default,
        metadata_plaintext_when_disabled,
        shred_stream_read_is_error,
        shred_read_all_redacts_and_does_not_error,
        messages_remain_after_shred,
        subscription_receives_plaintext,
        prefetch_false_get_json_data_decrypts,
        read_next_decrypts,
        set_stream_metadata_body_is_not_an_envelope,
        concurrent_first_append_one_key,
        append_after_shred_old_event_unreadable_new_event_readable,
        delete_stream_removes_key,
        legacy_plaintext_passes_through,
        tamper_is_decrypt_failed_not_shredded
    ].

init_per_testcase(metadata_plaintext_when_disabled, Config) ->
    start_case(Config, #{encrypt_metadata => false});
init_per_testcase(_Name, Config) ->
    start_case(Config, #{}).

end_per_testcase(_Name, Config) ->
    Store = ?config(store, Config),
    {store, sql_stream_store_crypto_store, Pid} = Store,
    true = supervised(Pid),
    Ref = monitor(process, Pid),
    ok = sql_stream_store:dispose(Store),
    ok = sql_stream_store:dispose(Store),
    receive
        {'DOWN', Ref, process, Pid, normal} ->
            ok
    after 5000 ->
        ct:fail({not_stopped, Pid})
    end,
    false = is_process_alive(Pid),
    false = supervised(Pid),
    {error, disposed} = sql_stream_store:read_head_position(Store),
    stop(?config(inner, Config)),
    ok.

supervised(Pid) ->
    lists:any(fun({_, Child, _, _}) -> Child =:= Pid end,
        supervisor:which_children(sql_stream_store_crypto_store_sup)).

append_then_read_returns_plaintext(Config) ->
    Plain = marker(<<"append-read">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Plain, undefined),
    [Message] = read_wrapped(Config, <<"s">>),
    Plain = Message#stream_message.json_data,
    <<"T">> = Message#stream_message.type.

unwrapped_read_is_envelope(Config) ->
    Plain = marker(<<"unwrapped">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Plain, undefined),
    [Message] = read_inner(Config, <<"s">>),
    true = sql_stream_store_crypto_encrypt:is_envelope(Message#stream_message.json_data),
    nomatch = binary:match(Message#stream_message.json_data, Plain),
    Map = json:decode(Message#stream_message.json_data),
    1 = maps:get(<<"v">>, Map),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map).

type_remains_plaintext(Config) ->
    append(Config, <<"s">>, <<"m1">>, <<"Invoice">>, marker(<<"type">>), undefined),
    [Inner] = read_inner(Config, <<"s">>),
    [Wrapped] = read_wrapped(Config, <<"s">>),
    <<"Invoice">> = Inner#stream_message.type,
    <<"Invoice">> = Wrapped#stream_message.type.

metadata_encrypted_by_default(Config) ->
    Data = marker(<<"data">>),
    Meta = marker(<<"meta">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Data, Meta),
    [Inner] = read_inner(Config, <<"s">>),
    true = sql_stream_store_crypto_encrypt:is_envelope(Inner#stream_message.json_metadata),
    nomatch = binary:match(Inner#stream_message.json_metadata, Meta),
    [Wrapped] = read_wrapped(Config, <<"s">>),
    Meta = Wrapped#stream_message.json_metadata,
    Data = Wrapped#stream_message.json_data.

metadata_plaintext_when_disabled(Config) ->
    Data = marker(<<"data">>),
    Meta = marker(<<"meta">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Data, Meta),
    [Inner] = read_inner(Config, <<"s">>),
    Meta = Inner#stream_message.json_metadata,
    true = sql_stream_store_crypto_encrypt:is_envelope(Inner#stream_message.json_data),
    [Wrapped] = read_wrapped(Config, <<"s">>),
    Meta = Wrapped#stream_message.json_metadata,
    Data = Wrapped#stream_message.json_data.

shred_stream_read_is_error(Config) ->
    append(Config, <<"s">>, <<"m1">>, <<"T">>, marker(<<"shred">>), undefined),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), <<"s">>),
    {error, shredded} = sql_stream_store:read_stream_forwards(?config(store, Config), <<"s">>, 0, 10, true).

shred_read_all_redacts_and_does_not_error(Config) ->
    append(Config, <<"s">>, <<"m1">>, <<"KeptType">>, marker(<<"all">>), undefined),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), <<"s">>),
    {ok, #read_all_page{messages = [Message], read_next = Next}} =
        sql_stream_store:read_all_forwards(?config(store, Config), 0, 10, true),
    {sql_stream_store_crypto_store, continue_read, _} = Next,
    false = is_function(Next),
    <<"{\"shredded\":true}">> = Message#stream_message.json_data,
    <<"KeptType">> = Message#stream_message.type.

messages_remain_after_shred(Config) ->
    Plain = marker(<<"remains">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Plain, undefined),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), <<"s">>),
    [Message] = read_inner(Config, <<"s">>),
    true = sql_stream_store_crypto_encrypt:is_envelope(Message#stream_message.json_data),
    nomatch = binary:match(Message#stream_message.json_data, Plain).

subscription_receives_plaintext(Config) ->
    Plain = marker(<<"sub">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Plain, undefined),
    Parent = self(),
    {ok, Sub} = sql_stream_store:subscribe_to_stream(
        ?config(store, Config),
        <<"s">>,
        undefined,
        fun(_Sub, Message) -> Parent ! {msg, Message} end,
        fun(_Sub, Reason, Error) -> Parent ! {dropped, Reason, Error} end,
        undefined,
        true
    ),
    ok = sql_stream_store:await_started(Sub),
    receive
        {msg, Message} ->
            Plain = Message#stream_message.json_data,
            <<"T">> = Message#stream_message.type;
        {dropped, Reason, Error} ->
            ct:fail({dropped, Reason, Error})
    after 5000 ->
        ct:fail(timeout)
    end,
    ok = sql_stream_store:dispose_subscription(Sub).

prefetch_false_get_json_data_decrypts(Config) ->
    Plain = marker(<<"prefetch">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Plain, undefined),
    {ok, #read_stream_page{messages = [Message]}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), <<"s">>, 0, 10, false),
    undefined = Message#stream_message.json_data,
    {sql_stream_store_crypto_store, decrypt_json, _} = Message#stream_message.get_json_data,
    false = is_function(Message#stream_message.get_json_data),
    {ok, Plain} = sql_stream_store:get_json_data(Message).

read_next_decrypts(Config) ->
    First = marker(<<"page-1">>),
    Second = marker(<<"page-2">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, First, undefined),
    append(Config, <<"s">>, <<"m2">>, <<"T">>, Second, undefined),
    {ok, Page} = sql_stream_store:read_stream_forwards(?config(store, Config), <<"s">>, 0, 1, true),
    [One] = Page#read_stream_page.messages,
    First = One#stream_message.json_data,
    {sql_stream_store_crypto_store, continue_read, _} = Page#read_stream_page.read_next,
    false = is_function(Page#read_stream_page.read_next),
    {ok, #read_stream_page{messages = [Two], read_next = Next}} = sql_stream_store:read_next(Page),
    {sql_stream_store_crypto_store, continue_read, _} = Next,
    false = is_function(Next),
    Second = Two#stream_message.json_data.

set_stream_metadata_body_is_not_an_envelope(Config) ->
    Store = ?config(store, Config),
    {ok, #set_stream_metadata_result{}} =
        sql_stream_store:set_stream_metadata(Store, <<"s">>, -2, 60, undefined, undefined),
    [Inner] = read_inner(Config, <<"$$s">>),
    false = sql_stream_store_crypto_encrypt:is_envelope(Inner#stream_message.json_data),
    true = binary:match(Inner#stream_message.json_data, <<"\"MaxAge\":">>) =/= nomatch,
    [Wrapped] = read_wrapped(Config, <<"$$s">>),
    InnerData = Inner#stream_message.json_data,
    InnerData = Wrapped#stream_message.json_data.

concurrent_first_append_one_key(Config) ->
    Store = ?config(store, Config),
    Parent = self(),
    spawn_append(Parent, Store, <<"m1">>, marker(<<"one">>)),
    spawn_append(Parent, Store, <<"m2">>, marker(<<"two">>)),
    {ok, _} = await_append(),
    {ok, _} = await_append(),
    Messages = read_wrapped(Config, <<"s">>),
    2 = length(Messages),
    lists:foreach(fun(Message) ->
        false = sql_stream_store_crypto_encrypt:is_envelope(Message#stream_message.json_data)
    end, Messages),
    {keys, sql_stream_store_crypto_keys_memory, Tab} = ?config(keys, Config),
    1 = sql_stream_store_crypto_keys_memory:count(Tab).

append_after_shred_old_event_unreadable_new_event_readable(Config) ->
    Store = ?config(store, Config),
    Old = marker(<<"old">>),
    New = marker(<<"new">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Old, undefined),
    ok = sql_stream_store_crypto:crypto_shred(Store, <<"s">>),
    append(Config, <<"s">>, <<"m2">>, <<"T">>, New, undefined),
    {error, decrypt_failed} =
        sql_stream_store:read_stream_forwards(Store, <<"s">>, 0, 1, true),
    {ok, #read_stream_page{messages = [Message]}} =
        sql_stream_store:read_stream_forwards(Store, <<"s">>, 1, 1, true),
    New = Message#stream_message.json_data,
    true = read_dek(Config, <<"s">>) =/= shredded.

delete_stream_removes_key(Config) ->
    Store = ?config(store, Config),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, marker(<<"del">>), undefined),
    {ok, #{}} = read_dek(Config, <<"s">>),
    ok = sql_stream_store:delete_stream(Store, <<"s">>, -2),
    shredded = read_dek(Config, <<"s">>).

legacy_plaintext_passes_through(Config) ->
    Plain = <<"{\"data\":\"legacy\"}">>,
    {ok, _} = sql_stream_store:append_to_stream(
        ?config(inner, Config),
        <<"s">>,
        -2,
        [message(<<"m1">>, <<"T">>, Plain, undefined)]
    ),
    [Message] = read_wrapped(Config, <<"s">>),
    Plain = Message#stream_message.json_data,
    shredded = read_dek(Config, <<"s">>).

tamper_is_decrypt_failed_not_shredded(Config) ->
    Plain = marker(<<"tamper">>),
    append(Config, <<"s">>, <<"m1">>, <<"T">>, Plain, undefined),
    [Inner] = read_inner(Config, <<"s">>),
    Tampered = flip_cipher(Inner#stream_message.json_data),
    ok = sql_stream_store_crypto_fake:tamper_json_data(
        ?config(inner, Config),
        <<"s">>,
        <<"m1">>,
        Tampered
    ),
    {error, decrypt_failed} =
        sql_stream_store:read_stream_forwards(?config(store, Config), <<"s">>, 0, 10, true).

start_case(Config, Opts) ->
    {ok, Inner} = sql_stream_store_crypto_fake:start(),
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"test">>,
        key => crypto:strong_rand_bytes(32)
    }),
    {ok, Store} = sql_stream_store_crypto:start_link(
        Inner,
        Opts#{keys => Keys, key_provider => Provider}
    ),
    [{inner, Inner}, {keys, Keys}, {store, Store}, {provider, Provider} | Config].

stop({store, _Mod, Pid}) ->
    try gen_server:stop(Pid) of
        _ ->
            ok
    catch
        exit:_ ->
            ok
    end.

append(Config, StreamId, MessageId, Type, Data, Meta) ->
    {ok, #append_result{}} = sql_stream_store:append_to_stream(
        ?config(store, Config),
        StreamId,
        -2,
        [message(MessageId, Type, Data, Meta)]
    ),
    ok.

message(Id, Type, Data, Meta) ->
    #new_stream_message{
        message_id = Id,
        type = Type,
        json_data = Data,
        json_metadata = Meta
    }.

read_dek(Config, StreamId) ->
    sql_stream_store_crypto_keys:read_key(
        ?config(keys, Config),
        StreamId,
        #{provider => ?config(provider, Config)}
    ).

read_wrapped(Config, StreamId) ->
    {ok, #read_stream_page{status = success, messages = Messages}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true),
    Messages.

read_inner(Config, StreamId) ->
    {ok, #read_stream_page{status = success, messages = Messages}} =
        sql_stream_store:read_stream_forwards(?config(inner, Config), StreamId, 0, 10, true),
    Messages.

marker(Name) ->
    <<"{\"data\":\"PLAINTEXT-MARKER-", Name/binary, "\"}">>.

spawn_append(Parent, Store, Id, Plain) ->
    spawn(fun() ->
        Result = sql_stream_store:append_to_stream(
            Store,
            <<"s">>,
            -2,
            [message(Id, <<"T">>, Plain, undefined)]
        ),
        Parent ! {appended, Result}
    end).

await_append() ->
    receive
        {appended, Result} ->
            Result
    after 5000 ->
        ct:fail(timeout)
    end.

flip_cipher(Envelope) ->
    Map = json:decode(Envelope),
    Cipher = base64:decode(maps:get(<<"c">>, Map)),
    <<Byte, Rest/binary>> = Cipher,
    Flipped = base64:encode(<<(Byte bxor 16#FF), Rest/binary>>),
    iolist_to_binary(json:encode(Map#{<<"c">> => Flipped})).

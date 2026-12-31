%%%-------------------------------------------------------------------
%% @doc Envelope wrap, migration, rotation, and group shred.
%% Memory keys. No Docker.
%% @end
%%%-------------------------------------------------------------------

-module(wrap_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    start_without_provider_is_error/1,
    new_key_is_wrapped_not_plaintext/1,
    migrate_wraps_legacy_rows/1,
    read_legacy_row_during_migration/1,
    wrapped_without_provider_is_error/1,
    rotate_keeps_plaintext/1,
    group_shred_hides_member_streams/1,
    stream_shred_keeps_sibling_under_group/1,
    bind_does_not_infer_tenant_from_stream_id/1,
    reserved_id_cannot_shred_a_group/1,
    bind_survives_restart/1,
    strict_rejects_plaintext_rows/1,
    bad_key_row_hides_material/1,
    dollar_stream_stays_readable/1,
    bad_provider_options_hide_key/1
]).

all() ->
    [
        start_without_provider_is_error,
        new_key_is_wrapped_not_plaintext,
        migrate_wraps_legacy_rows,
        read_legacy_row_during_migration,
        wrapped_without_provider_is_error,
        rotate_keeps_plaintext,
        group_shred_hides_member_streams,
        stream_shred_keeps_sibling_under_group,
        bind_does_not_infer_tenant_from_stream_id,
        reserved_id_cannot_shred_a_group,
        bind_survives_restart,
        strict_rejects_plaintext_rows,
        bad_key_row_hides_material,
        dollar_stream_stays_readable,
        bad_provider_options_hide_key
    ].

init_per_testcase(start_without_provider_is_error, Config) ->
    Config;
init_per_testcase(bad_provider_options_hide_key, Config) ->
    Config;
init_per_testcase(wrapped_without_provider_is_error, Config) ->
    start_keys_only(Config);
init_per_testcase(_Name, Config) ->
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"local-1">>,
        key => crypto:strong_rand_bytes(32)
    }),
    start_case(Config, #{key_provider => Provider}).

end_per_testcase(_Name, Config) ->
    case ?config(store, Config) of
        undefined ->
            ok;
        Store ->
            _ = sql_stream_store:dispose(Store),
            ok
    end,
    stop(?config(inner, Config)),
    ok.

start_without_provider_is_error(_Config) ->
    {ok, Inner} = sql_stream_store_crypto_fake:start(),
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    {error, key_provider_required} =
        sql_stream_store_crypto:start_link(Inner, #{keys => Keys}),
    {error, key_provider_required} =
        sql_stream_store_crypto_keys:get_or_create(Keys, <<"s">>),
    stop(Inner).

new_key_is_wrapped_not_plaintext(Config) ->
    Plain = marker(<<"wrap">>),
    append(Config, <<"s">>, <<"m1">>, Plain),
    [Message] = read_wrapped(Config, <<"s">>),
    Plain = Message#stream_message.json_data,
    {ok, [[Material, <<"AES-256-GCM">>, true]]} =
        sql_stream_store_crypto_keys_memory:select(tab(Config), <<"s">>),
    true = sql_stream_store_crypto_wrap:is_wrap(Material),
    false = byte_size(Material) =:= 32.

migrate_wraps_legacy_rows(Config) ->
    Keys = ?config(keys, Config),
    Dek = crypto:strong_rand_bytes(32),
    ok = sql_stream_store_crypto_keys_memory:insert_row(tab(Config), <<"legacy">>, Dek, <<"AES-256-GCM">>, false),
    {ok, #{wrapped := 1}} = sql_stream_store_crypto:migrate_keys(?config(store, Config)),
    {ok, [[Material, _, true]]} = sql_stream_store_crypto_keys_memory:select(tab(Config), <<"legacy">>),
    true = sql_stream_store_crypto_wrap:is_wrap(Material),
    Provider = maps:get(key_provider, ?config(provider_opts, Config)),
    {ok, #{key_material := Dek}} = sql_stream_store_crypto_keys:read_key(
        Keys,
        <<"legacy">>,
        #{provider => Provider}
    ).

read_legacy_row_during_migration(Config) ->
    Store = ?config(store, Config),
    Plain = marker(<<"legacy-read">>),
    {ok, _} = sql_stream_store:append_to_stream(
        ?config(inner, Config),
        <<"legacy">>,
        -2,
        [message(<<"m1">>, Plain)]
    ),
    %% Write a 1.1.0-style key and a payload envelope under that DEK.
    Dek = crypto:strong_rand_bytes(32),
    ok = sql_stream_store_crypto_keys_memory:insert_row(
        tab(Config), <<"legacy">>, Dek, <<"AES-256-GCM">>, false
    ),
    Aad = <<"legacy", 0, "m1", 0, "json_data">>,
    {ok, Envelope} = sql_stream_store_crypto_encrypt:encrypt(Dek, Plain, Aad),
    ok = sql_stream_store_crypto_fake:tamper_json_data(?config(inner, Config), <<"legacy">>, <<"m1">>, Envelope),
    [Message] = read_wrapped(Config, <<"legacy">>),
    Plain = Message#stream_message.json_data,
    {ok, _} = sql_stream_store_crypto:migrate_keys(Store),
    [After] = read_wrapped(Config, <<"legacy">>),
    Plain = After#stream_message.json_data.

wrapped_without_provider_is_error(Config) ->
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"local-1">>,
        key => crypto:strong_rand_bytes(32)
    }),
    %% Insert a wrapped row, then read with the default no-provider handle.
    Dek = crypto:strong_rand_bytes(32),
    {provider, Mod, State} = Provider,
    {ok, Blob} = Mod:wrap(State, Dek, sql_stream_store_crypto_wrap:dek_aad(<<"s">>)),
    ok = sql_stream_store_crypto_keys_memory:insert_row(
        tab(Config), <<"s">>, Blob, <<"AES-256-GCM">>, true
    ),
    {error, key_provider_required} =
        sql_stream_store_crypto_keys:read_key(?config(keys, Config), <<"s">>).

rotate_keeps_plaintext(Config) ->
    Plain = marker(<<"rotate">>),
    append(Config, <<"s">>, <<"m1">>, Plain),
    {ok, #{rewrapped := N}} = sql_stream_store_crypto:rotate_keys(?config(store, Config)),
    true = N >= 1,
    [Message] = read_wrapped(Config, <<"s">>),
    Plain = Message#stream_message.json_data.

group_shred_hides_member_streams(Config) ->
    Store = ?config(store, Config),
    ok = sql_stream_store_crypto:bind_stream(Store, <<"a">>, <<"tenant-a">>),
    ok = sql_stream_store_crypto:bind_stream(Store, <<"b">>, <<"tenant-a">>),
    append(Config, <<"a">>, <<"m1">>, marker(<<"a">>)),
    append(Config, <<"b">>, <<"m2">>, marker(<<"b">>)),
    ok = sql_stream_store_crypto:crypto_shred_group(Store, <<"tenant-a">>),
    {error, shredded} = sql_stream_store:read_stream_forwards(Store, <<"a">>, 0, 10, true),
    {error, shredded} = sql_stream_store:read_stream_forwards(Store, <<"b">>, 0, 10, true).

stream_shred_keeps_sibling_under_group(Config) ->
    Store = ?config(store, Config),
    PlainB = marker(<<"keep-b">>),
    ok = sql_stream_store_crypto:bind_stream(Store, <<"a">>, <<"tenant-a">>),
    ok = sql_stream_store_crypto:bind_stream(Store, <<"b">>, <<"tenant-a">>),
    append(Config, <<"a">>, <<"m1">>, marker(<<"drop-a">>)),
    append(Config, <<"b">>, <<"m2">>, PlainB),
    ok = sql_stream_store_crypto:crypto_shred(Store, <<"a">>),
    {error, shredded} = sql_stream_store:read_stream_forwards(Store, <<"a">>, 0, 10, true),
    [Message] = read_wrapped(Config, <<"b">>),
    PlainB = Message#stream_message.json_data.

dollar_stream_stays_readable(Config) ->
    Store = ?config(store, Config),
    Plain = marker(<<"dollar">>),
    append(Config, <<"$foo">>, <<"m1">>, Plain),
    [Message] = read_wrapped(Config, <<"$foo">>),
    Plain = Message#stream_message.json_data,
    ok = sql_stream_store_crypto:crypto_shred(Store, <<"$foo">>),
    {error, shredded} = sql_stream_store:read_stream_forwards(Store, <<"$foo">>, 0, 10, true).

bad_provider_options_hide_key(_Config) ->
    Key = <<"MASTER-KEY-LEAK-TEST-BYTES-32!!!">>,
    Error = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"local-1">>,
        key => Key,
        previous => bad
    }),
    {error, {bad_options, previous}} = Error,
    Text = lists:flatten(io_lib:format("~p", [Error])),
    nomatch = string:find(Text, binary_to_list(Key)),
    Short = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"local-1">>,
        key => <<"short">>
    }),
    {error, bad_options} = Short,
    ShortText = lists:flatten(io_lib:format("~p", [Short])),
    nomatch = string:find(ShortText, "short").

reserved_id_cannot_shred_a_group(Config) ->
    Store = ?config(store, Config),
    ok = sql_stream_store_crypto:ensure_group(Store, <<"tenant-a">>),
    {error, {reserved_stream_id, <<"$kek:tenant-a">>}} =
        sql_stream_store_crypto:crypto_shred(Store, <<"$kek:tenant-a">>),
    {error, {reserved_stream_id, <<"$kek:tenant-a">>}} =
        sql_stream_store_crypto_keys:delete_original(?config(keys, Config), <<"$kek:tenant-a">>),
    {ok, [[_Material, _, true]]} =
        sql_stream_store_crypto_keys_memory:select(tab(Config), <<"$kek:tenant-a">>).

bind_survives_restart(Config) ->
    Store = ?config(store, Config),
    ok = sql_stream_store_crypto:bind_stream(Store, <<"a">>, <<"tenant-a">>),
    ok = sql_stream_store:dispose(Store),
    {ok, Inner} = sql_stream_store_crypto_fake:start(),
    {ok, Store2} = sql_stream_store_crypto:start_link(
        Inner,
        (?config(provider_opts, Config))#{keys => ?config(keys, Config)}
    ),
    try
        append_store(Store2, <<"a">>, <<"m1">>, marker(<<"bound">>)),
        {ok, [[Material, _, true]]} =
            sql_stream_store_crypto_keys_memory:select(tab(Config), <<"a">>),
        {ok, #{group := <<"tenant-a">>}} = sql_stream_store_crypto_wrap:decode(Material),
        ok = sql_stream_store_crypto:crypto_shred_group(Store2, <<"tenant-a">>),
        {error, shredded} = sql_stream_store:read_stream_forwards(Store2, <<"a">>, 0, 10, true)
    after
        _ = sql_stream_store:dispose(Store2),
        stop(Inner)
    end.

strict_rejects_plaintext_rows(Config) ->
    Store = ?config(store, Config),
    Dek = crypto:strong_rand_bytes(32),
    ok = sql_stream_store_crypto_keys_memory:insert_row(
        tab(Config), <<"legacy">>, Dek, <<"AES-256-GCM">>, false
    ),
    {ok, _} = sql_stream_store_crypto:migrate_keys(Store),
    ok = sql_stream_store_crypto_keys_memory:insert_row(
        tab(Config), <<"still-plain">>, Dek, <<"AES-256-GCM">>, false
    ),
    ok = sql_stream_store_crypto:enable_strict(Store),
    {error, unwrapped_key_rejected} =
        sql_stream_store_crypto_keys:read_key(
            ?config(keys, Config),
            <<"still-plain">>,
            #{provider => maps:get(key_provider, ?config(provider_opts, Config))}
        ).

bad_key_row_hides_material(Config) ->
    Secret = <<"SECRET-KEY-MATERIAL-MUST-NOT-LEAK">>,
    ok = sql_stream_store_crypto_keys_memory:insert_row(
        tab(Config), <<"bad">>, Secret, <<"AES-256-GCM">>, true
    ),
    Error = sql_stream_store_crypto_keys:read_key(
        ?config(keys, Config),
        <<"bad">>,
        #{provider => maps:get(key_provider, ?config(provider_opts, Config))}
    ),
    {error, bad_key_row} = Error,
    Text = lists:flatten(io_lib:format("~p", [Error])),
    nomatch = string:find(Text, binary_to_list(Secret)).

bind_does_not_infer_tenant_from_stream_id(Config) ->
    Store = ?config(store, Config),
    append(Config, <<"t/acme/ticket/1">>, <<"m1">>, marker(<<"tenant">>)),
    {ok, [[Material, _, true]]} =
        sql_stream_store_crypto_keys_memory:select(tab(Config), <<"t/acme/ticket/1">>),
    {ok, #{group := undefined}} = sql_stream_store_crypto_wrap:decode(Material),
    ok = sql_stream_store_crypto:crypto_shred_group(Store, <<"acme">>),
    [Message] = read_wrapped(Config, <<"t/acme/ticket/1">>),
    Plain = marker(<<"tenant">>),
    Plain = Message#stream_message.json_data.

start_keys_only(Config) ->
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    [{keys, Keys} | Config].

start_case(Config, Opts) ->
    {ok, Inner} = sql_stream_store_crypto_fake:start(),
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    {ok, Store} = sql_stream_store_crypto:start_link(Inner, Opts#{keys => Keys}),
    [{inner, Inner}, {keys, Keys}, {store, Store}, {provider_opts, Opts} | Config].

tab(Config) ->
    {keys, sql_stream_store_crypto_keys_memory, Tab} = ?config(keys, Config),
    Tab.

stop({store, _Mod, Pid}) ->
    try gen_server:stop(Pid) of
        _ -> ok
    catch
        exit:_ -> ok
    end;
stop(_) ->
    ok.

append(Config, StreamId, MessageId, Data) ->
    append_store(?config(store, Config), StreamId, MessageId, Data).

append_store(Store, StreamId, MessageId, Data) ->
    {ok, #append_result{}} = sql_stream_store:append_to_stream(
        Store,
        StreamId,
        -2,
        [message(MessageId, Data)]
    ),
    ok.

message(Id, Data) ->
    #new_stream_message{
        message_id = Id,
        type = <<"T">>,
        json_data = Data,
        json_metadata = undefined
    }.

read_wrapped(Config, StreamId) ->
    {ok, #read_stream_page{status = success, messages = Messages}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true),
    Messages.

marker(Name) ->
    <<"{\"data\":\"PLAINTEXT-MARKER-", Name/binary, "\"}">>.

-- Run once in Supabase SQL Editor after replacing both example codes below.
-- Give the team code to employees. Keep the manager code private.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists private;

revoke all on schema private from public, anon, authenticated;

create table if not exists private.team_config (
    id boolean primary key default true check (id),
    team_code_hash text not null,
    manager_code_hash text not null,
    state jsonb not null default '{"managers":{},"employees":{},"requests":[]}'::jsonb
);

revoke all on table private.team_config from public, anon, authenticated;

insert into private.team_config (id, team_code_hash, manager_code_hash)
values (
    true,
    extensions.crypt('REPLACE_WITH_A_PRIVATE_TEAM_CODE', extensions.gen_salt('bf')),
    extensions.crypt('REPLACE_WITH_A_DIFFERENT_MANAGER_CODE', extensions.gen_salt('bf'))
)
on conflict (id) do nothing;

create or replace function public.team_state_read(p_team_code text)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public, extensions, private
as $$
declare
    result jsonb;
begin
    select state into result
    from private.team_config
    where id
      and team_code_hash = extensions.crypt(p_team_code, team_code_hash);

    if not found then
        raise exception 'Invalid team code' using errcode = '42501';
    end if;

    return result;
end;
$$;

create or replace function public.team_manager_verify(p_team_code text, p_manager_code text)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, extensions, private
as $$
begin
    if not exists (
        select 1
        from private.team_config
        where id
          and team_code_hash = extensions.crypt(p_team_code, team_code_hash)
          and manager_code_hash = extensions.crypt(p_manager_code, manager_code_hash)
    ) then
        raise exception 'Invalid manager code' using errcode = '42501';
    end if;

    return true;
end;
$$;

create or replace function public.team_state_save_employee(
    p_team_code text,
    p_employees jsonb,
    p_requests jsonb
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, extensions, private
as $$
declare
    current_state jsonb;
    current_requests jsonb;
    new_requests jsonb;
begin
    select state into current_state
    from private.team_config
    where id
      and team_code_hash = extensions.crypt(p_team_code, team_code_hash)
    for update;

    if not found then
        raise exception 'Invalid team code' using errcode = '42501';
    end if;

    current_requests := coalesce(current_state->'requests', '[]'::jsonb);

    select coalesce(jsonb_agg(request_item order by request_order), '[]'::jsonb)
    into new_requests
    from (
        select distinct on (request_item->>'id') request_item, request_order
        from jsonb_array_elements(coalesce(p_requests, '[]'::jsonb))
             with ordinality as submitted(request_item, request_order)
        where jsonb_typeof(request_item) = 'object'
          and request_item->>'status' = 'pending'
          and not exists (
              select 1
              from jsonb_array_elements(current_requests) as existing(request_item)
              where existing.request_item->>'id' = submitted.request_item->>'id'
          )
        order by request_item->>'id', request_order desc
    ) pending_submissions;

    update private.team_config
    set state = jsonb_set(
        jsonb_set(
            current_state,
            '{employees}',
            coalesce(current_state->'employees', '{}'::jsonb) || coalesce(p_employees, '{}'::jsonb),
            true
        ),
        '{requests}',
        current_requests || new_requests,
        true
    )
    where id;

    return true;
end;
$$;

create or replace function public.team_state_save_manager(
    p_team_code text,
    p_manager_code text,
    p_managers jsonb,
    p_employees jsonb,
    p_requests jsonb
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, extensions, private
as $$
declare
    current_state jsonb;
    merged_requests jsonb;
begin
    select state into current_state
    from private.team_config
    where id
      and team_code_hash = extensions.crypt(p_team_code, team_code_hash)
      and manager_code_hash = extensions.crypt(p_manager_code, manager_code_hash)
    for update;

    if not found then
        raise exception 'Invalid team or manager code' using errcode = '42501';
    end if;

    select coalesce(jsonb_agg(request_item order by request_order), '[]'::jsonb)
    into merged_requests
    from (
        select distinct on (request_item->>'id') request_item, request_order
        from jsonb_array_elements(
            coalesce(current_state->'requests', '[]'::jsonb) || coalesce(p_requests, '[]'::jsonb)
        ) with ordinality as all_requests(request_item, request_order)
        where jsonb_typeof(request_item) = 'object'
        order by request_item->>'id', request_order desc
    ) latest_requests;

    update private.team_config
    set state = jsonb_set(
        jsonb_set(
            jsonb_set(
                current_state,
                '{managers}',
                coalesce(current_state->'managers', '{}'::jsonb) || coalesce(p_managers, '{}'::jsonb),
                true
            ),
            '{employees}',
            coalesce(current_state->'employees', '{}'::jsonb) || coalesce(p_employees, '{}'::jsonb),
            true
        ),
        '{requests}',
        merged_requests,
        true
    )
    where id;

    return true;
end;
$$;

revoke all on function public.team_state_read(text) from public;
revoke all on function public.team_manager_verify(text, text) from public;
revoke all on function public.team_state_save_employee(text, jsonb, jsonb) from public;
revoke all on function public.team_state_save_manager(text, text, jsonb, jsonb, jsonb) from public;

grant execute on function public.team_state_read(text) to anon, authenticated;
grant execute on function public.team_manager_verify(text, text) to anon, authenticated;
grant execute on function public.team_state_save_employee(text, jsonb, jsonb) to anon, authenticated;
grant execute on function public.team_state_save_manager(text, text, jsonb, jsonb, jsonb) to anon, authenticated;

notify pgrst, 'reload schema';

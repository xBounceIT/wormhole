-- Version 105: assign ordinary groups atomically when issuing a member invitation.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='30s';
DO $lock$
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtextextended('wormhole/schema/{{WORKSPACE_ID}}',0)) THEN
        RAISE EXCEPTION 'Workspace migration in progress' USING ERRCODE='55P03';
    END IF;
END
$lock$;
SET LOCAL ROLE wh_{{TAG}}_owner;
DO $guard$
BEGIN
    PERFORM FROM wormhole_data.workspace_meta WHERE singleton AND workspace_id='{{WORKSPACE_ID}}'::uuid
        AND role_tag='{{TAG}}' AND schema_version=104 FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'Workspace migration identity or version mismatch' USING ERRCODE='55000'; END IF;
END
$guard$;

ALTER TABLE wormhole_data.invites ADD COLUMN member_groups_digest bytea CHECK(octet_length(member_groups_digest)=32);

CREATE FUNCTION wormhole_data.member_invitation_group_uses_keys(p_group uuid)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $keys$
    SELECT EXISTS(SELECT FROM wormhole_data.boundary_grants WHERE group_id=p_group)
        OR EXISTS(SELECT FROM wormhole_data.keys WHERE kind='group' AND owner_id=p_group)
        OR EXISTS(SELECT FROM wormhole_data.group_members WHERE group_id=p_group AND signature IS NOT NULL)
$keys$;
REVOKE ALL ON FUNCTION wormhole_data.member_invitation_group_uses_keys(uuid) FROM PUBLIC;

CREATE FUNCTION wormhole_api_v1.member_invitation_groups(p_capability bytea,p_after uuid,p_policy bytea,p_account bytea)
RETURNS TABLE(status text,payload jsonb) LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' SET statement_timeout='15s' AS $options$
DECLARE actor record; result jsonb;
BEGIN
    SELECT * INTO STRICT actor FROM wormhole_data.require_device(p_capability);
    IF NOT EXISTS(SELECT FROM wormhole_data.users u WHERE u.id=actor.user_id AND u.is_admin AND NOT u.disabled)
        OR NOT EXISTS(SELECT FROM wormhole_data.current_connection_tls() tls WHERE tls.ssl) THEN
        RETURN QUERY SELECT 'unavailable'::text,NULL::jsonb; RETURN;
    END IF;
    IF NOT EXISTS(SELECT FROM wormhole_data.workspace_meta m WHERE m.singleton AND m.state='ready'
            AND sha256(m.signed_profile)=p_policy FOR SHARE NOWAIT)
        OR NOT EXISTS(SELECT FROM wormhole_data.user_key_states s WHERE s.user_id=actor.user_id AND sha256(s.signed_state)=p_account
            AND convert_from(s.signed_state,'UTF8')::jsonb->>'active'='true' FOR SHARE NOWAIT) THEN
        RETURN QUERY SELECT 'stale'::text,NULL::jsonb; RETURN;
    END IF;
    SELECT jsonb_agg(jsonb_build_array(x.id,x.name,x.row_version::text) ORDER BY x.id) INTO result FROM (
        SELECT g.id,g.name,g.row_version FROM wormhole_data.groups g
        WHERE (p_after IS NULL OR g.id>p_after) AND NOT wormhole_data.member_invitation_group_uses_keys(g.id)
        ORDER BY g.id LIMIT 26
    ) x;
    RETURN QUERY SELECT 'ready'::text,coalesce(result,'[]'::jsonb);
END
$options$;
REVOKE ALL ON FUNCTION wormhole_api_v1.member_invitation_groups(bytea,uuid,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wormhole_api_v1.member_invitation_groups(bytea,uuid,bytea,bytea) TO wh_{{TAG}}_user;

CREATE FUNCTION wormhole_api_v1.publish_grouped_member_invitation(p_capability bytea,p_holder uuid,p_holder_version integer,
    p_signer uuid,p_signer_version integer,p_tls_sequence bigint,p_tls_digest bytea,p_profile_digest bytea,p_account_digest bytea,
    p jsonb,p_verifier text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' SET statement_timeout='30s'
AS $publish$
DECLARE groups jsonb; selected jsonb; group_id uuid; last_group uuid; revision bigint; result text;
    issuance uuid; group_digest bytea; receipt bytea;
BEGIN
    IF NOT coalesce(wormhole_api_v1.account_reset_publication_ready(),false) THEN
        RAISE EXCEPTION 'Member invitation publication logging is enabled' USING ERRCODE='WH024';
    END IF;
    groups:=p->'groups';
    IF jsonb_typeof(groups) IS DISTINCT FROM 'array' OR jsonb_array_length(groups) NOT BETWEEN 1 AND 64
        OR octet_length(p::text)>65536 OR p ? 'replaces' THEN
        RAISE EXCEPTION 'Invalid group selection' USING ERRCODE='22023';
    END IF;
    -- The base publication authenticates custody, pins the current policy and
    -- checks parameter logging before creating the account and enrollment login.
    result:=wormhole_api_v1.publish_member_invitation(p_capability,p_holder,p_holder_version,p_signer,p_signer_version,
        p_tls_sequence,p_tls_digest,p_profile_digest,p_account_digest,p,p_verifier);
    IF result IS DISTINCT FROM 'published' THEN RAISE EXCEPTION 'Member invitation changed' USING ERRCODE='WH010'; END IF;
    issuance:=(p#>>'{context,inviteId}')::uuid;
    SELECT i.member_groups_digest INTO STRICT receipt FROM wormhole_data.invites i WHERE i.id=issuance FOR UPDATE NOWAIT;
    group_digest:=sha256(convert_to(groups::text,'UTF8'));
    IF receipt IS NOT NULL THEN
        IF receipt IS DISTINCT FROM group_digest THEN RAISE EXCEPTION 'Invitation groups changed' USING ERRCODE='WH010'; END IF;
        RETURN 'published';
    END IF;
    FOR selected IN SELECT value FROM jsonb_array_elements(groups) LOOP
        group_id:=(selected->>'groupId')::uuid; revision:=(selected->>'revision')::bigint;
        IF selected IS DISTINCT FROM jsonb_build_object('groupId',group_id,'revision',revision::text)
            OR group_id IS NULL OR group_id='00000000-0000-0000-0000-000000000000'::uuid OR group_id<=last_group
            OR revision IS NULL OR revision<1 THEN RAISE EXCEPTION 'Invalid group selection' USING ERRCODE='22023'; END IF;
        SELECT a.status INTO STRICT result FROM wormhole_api_v1.admin_groups(p_capability,'add-member',group_id,revision,
            NULL,p#>>'{context,loginName}',NULL,NULL,p_profile_digest,p_account_digest) a;
        IF result IS DISTINCT FROM 'changed' THEN RAISE EXCEPTION 'Invitation groups changed' USING ERRCODE='WH010'; END IF;
        last_group:=group_id;
    END LOOP;
    UPDATE wormhole_data.invites SET member_groups_digest=group_digest WHERE id=issuance;
    RETURN 'published';
END
$publish$;
REVOKE ALL ON FUNCTION wormhole_api_v1.publish_grouped_member_invitation(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wormhole_api_v1.publish_grouped_member_invitation(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,jsonb,text) TO wh_{{TAG}}_user;

CREATE OR REPLACE FUNCTION wormhole_data.pending_member_invitation(p_invite uuid)
RETURNS TABLE(user_id uuid,login_name text,display_name text,state_sequence bigint,signed_state bytea,manifest bytea,encryption_id uuid,signing_id uuid)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $eligible$
DECLARE candidate record;
BEGIN
    SELECT i.user_id,u.login_name,coalesce(u.name,'') AS display_name,s.state_sequence,s.signed_state,i.manifest,
        enc.key_id AS encryption_id,sign.key_id AS signing_id INTO candidate
    FROM wormhole_data.invites i JOIN wormhole_data.users u ON u.id=i.user_id
    JOIN wormhole_data.invitation_logins l ON l.invite_id=i.id
    JOIN wormhole_data.user_key_states s ON s.user_id=i.user_id
    JOIN wormhole_data.keys enc ON (enc.key_id,enc.key_version)=(i.bootstrap_enc_key_id,1)
    JOIN wormhole_data.keys sign ON (sign.key_id,sign.key_version)=(i.bootstrap_sign_key_id,1)
    WHERE i.id=p_invite AND i.kind='invite' AND i.member_request_digest IS NOT NULL
        AND NOT u.disabled AND NOT u.is_admin AND i.used_at IS NULL AND i.superseded_by IS NULL AND NOT l.revoked
        AND i.bootstrap_enc_key_version=1 AND i.bootstrap_sign_key_version=1 AND enc.status='pending' AND sign.status='pending'
        AND enc.owner_id=u.id AND sign.owner_id=u.id AND enc.kind='user-enc' AND sign.kind='user-sign'
        AND s.state_sequence<9223372036854775807 AND octet_length(i.manifest)<=16384
    FOR UPDATE OF i,l,u,s,enc,sign NOWAIT;
    IF NOT FOUND THEN RETURN; END IF;
    IF EXISTS(SELECT FROM wormhole_data.devices d WHERE d.user_id=candidate.user_id)
       OR EXISTS(SELECT FROM wormhole_data.user_enrollments e WHERE e.user_id=candidate.user_id)
       OR EXISTS(SELECT FROM wormhole_data.account_auth a WHERE a.user_id=candidate.user_id)
       OR EXISTS(SELECT FROM wormhole_data.group_members m WHERE m.user_id=candidate.user_id
           AND wormhole_data.member_invitation_group_uses_keys(m.group_id))
       OR EXISTS(SELECT FROM wormhole_data.grants g WHERE g.user_id=candidate.user_id)
       OR EXISTS(SELECT FROM wormhole_data.key_copies c WHERE c.holder_key_id IN (candidate.encryption_id,candidate.signing_id))
       OR EXISTS(SELECT FROM wormhole_data.invites other WHERE other.user_id=candidate.user_id AND other.id<>p_invite
           AND other.superseded_by IS NULL AND other.used_at IS NULL) THEN RETURN; END IF;
    RETURN QUERY SELECT candidate.user_id,candidate.login_name,candidate.display_name,candidate.state_sequence,
        candidate.signed_state,candidate.manifest,candidate.encryption_id,candidate.signing_id;
END
$eligible$;

{{WEB_SUSPENSION_RESTORE_DEFINITION}}
UPDATE wormhole_data.workspace_meta SET schema_version=105 WHERE singleton;
COMMIT;

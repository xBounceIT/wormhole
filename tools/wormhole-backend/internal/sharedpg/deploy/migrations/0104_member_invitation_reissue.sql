-- Version 104: replace an unredeemed ordinary member invitation in one transaction.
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
        AND role_tag='{{TAG}}' AND schema_version=103 FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'Workspace migration identity or version mismatch' USING ERRCODE='55000'; END IF;
END
$guard$;

ALTER TABLE wormhole_data.invites
    ADD COLUMN superseded_by uuid REFERENCES wormhole_data.invites(id),
    DROP CONSTRAINT invites_pending_bootstrap,
    ADD CONSTRAINT invites_pending_bootstrap CHECK(bootstrap_envelope IS NOT NULL OR used_at IS NOT NULL OR superseded_by IS NOT NULL),
    ADD CHECK(superseded_by IS NULL OR (superseded_by<>id AND bootstrap_envelope IS NULL AND used_at IS NULL));

-- Lock the invite, login, account and key parents before inspecting their dependants.
-- A pending account with access assigned elsewhere needs a signed group rekey.
CREATE FUNCTION wormhole_data.pending_member_invitation(p_invite uuid)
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
       OR EXISTS(SELECT FROM wormhole_data.group_members m WHERE m.user_id=candidate.user_id)
       OR EXISTS(SELECT FROM wormhole_data.grants g WHERE g.user_id=candidate.user_id)
       OR EXISTS(SELECT FROM wormhole_data.key_copies c WHERE c.holder_key_id IN (candidate.encryption_id,candidate.signing_id))
       OR EXISTS(SELECT FROM wormhole_data.invites other WHERE other.user_id=candidate.user_id AND other.id<>p_invite
           AND other.superseded_by IS NULL AND other.used_at IS NULL) THEN RETURN; END IF;
    RETURN QUERY SELECT candidate.user_id,candidate.login_name,candidate.display_name,candidate.state_sequence,
        candidate.signed_state,candidate.manifest,candidate.encryption_id,candidate.signing_id;
END
$eligible$;
REVOKE ALL ON FUNCTION wormhole_data.pending_member_invitation(uuid) FROM PUBLIC;

CREATE FUNCTION wormhole_api_v1.member_invitation_reissue_signer(p_capability bytea,p_holder uuid,p_holder_version integer,
    p_signer uuid,p_signer_version integer,p_tls_sequence bigint,p_tls_digest bytea,p_profile_digest bytea,p_account_digest bytea,p_invite uuid)
RETURNS TABLE(role_tag text,database_name text,key_id uuid,key_version integer,enc bytea,ciphertext bytea,proof bytea,
    login_name text,display_name text,manifest bytea,signed_state bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' SET statement_timeout='15s' AS $material$
DECLARE actor record; target record;
BEGIN
    SELECT * INTO actor FROM wormhole_data.account_recovery_context(p_capability,p_holder,p_holder_version,
        p_signer,p_signer_version,p_tls_sequence,p_tls_digest,p_profile_digest,p_account_digest,false);
    IF NOT FOUND OR NOT actor.custodian THEN RAISE EXCEPTION 'Member invitation unavailable' USING ERRCODE='WH020'; END IF;
    SELECT * INTO target FROM wormhole_data.pending_member_invitation(p_invite);
    IF NOT FOUND THEN RETURN; END IF;
    RETURN QUERY SELECT '{{TAG}}'::text,current_database()::text,c.key_id,c.key_version,c.enc,c.ciphertext,c.signature,
        target.login_name,target.display_name,target.manifest,target.signed_state
        FROM wormhole_data.key_copies c WHERE (c.key_id,c.key_version)=(actor.organisation_signer,actor.organisation_version)
        AND (c.holder_key_id,c.holder_key_version)=(p_holder,p_holder_version)
        AND (c.issuer_key_id,c.issuer_key_version)=(p_signer,p_signer_version) AND c.suite=2 FOR SHARE NOWAIT;
    PERFORM wormhole_data.audit_server_ca(actor.actor,actor.session_id,actor.app_version,'member_invitation_reissue_material','signer_copy_released');
END
$material$;
REVOKE ALL ON FUNCTION wormhole_api_v1.member_invitation_reissue_signer(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wormhole_api_v1.member_invitation_reissue_signer(bytea,uuid,integer,uuid,integer,bigint,bytea,bytea,bytea,uuid) TO wh_{{TAG}}_user;

CREATE OR REPLACE FUNCTION wormhole_api_v1.publish_member_invitation(p_capability bytea,p_holder uuid,p_holder_version integer,
    p_signer uuid,p_signer_version integer,p_tls_sequence bigint,p_tls_digest bytea,p_profile_digest bytea,p_account_digest bytea,
    p jsonb,p_verifier text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' SET statement_timeout='15s' SET timezone='UTC'
AS $publish$
DECLARE actor record; prior record; invite jsonb; subject uuid; issuance uuid; login text; expiry timestamptz;
    enc_cert jsonb; sign_cert jsonb; enc_key uuid; sign_key uuid; cert jsonb; manifest bytea; body jsonb;
    state bytea; state_json jsonb; digest bytea; verifier_hash bytea; authority jsonb;
    predecessor uuid; target record; next_sequence bigint:=1;
BEGIN
    IF NOT coalesce(wormhole_api_v1.account_reset_publication_ready(),false) THEN
        RAISE EXCEPTION 'Member invitation publication logging is enabled' USING ERRCODE='WH024';
    END IF;
    SELECT * INTO actor FROM wormhole_data.account_recovery_context(p_capability,p_holder,p_holder_version,
        p_signer,p_signer_version,p_tls_sequence,p_tls_digest,p_profile_digest,p_account_digest,true);
    IF NOT FOUND OR NOT actor.custodian THEN RAISE EXCEPTION 'Member invitation unavailable' USING ERRCODE='WH020'; END IF;
    IF jsonb_typeof(p) IS DISTINCT FROM 'object' OR octet_length(p::text)>65536 OR p_verifier IS NULL
        OR jsonb_typeof(p->'name') IS DISTINCT FROM 'string' OR octet_length(p->>'name')>4096 OR p->>'name'~'[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Invalid member invitation' USING ERRCODE='22023';
    END IF;
    PERFORM FROM wormhole_data.parse_scram_verifier(p_verifier);
    invite:=p->'context'; subject:=(invite->>'userId')::uuid; issuance:=(invite->>'inviteId')::uuid; login:=invite->>'loginName';
    expiry:=to_timestamp((p->>'expiresAt')::bigint);
    IF invite->>'workspaceId' IS DISTINCT FROM '{{WORKSPACE_ID}}' OR login IS NULL OR octet_length(login) NOT BETWEEN 1 AND 256
        OR login~'[[:cntrl:]]' OR login IS DISTINCT FROM normalize(lower(login),NFC)
        OR expiry IS NULL OR expiry<=clock_timestamp() OR expiry>clock_timestamp()+interval '72 hours' THEN
        RAISE EXCEPTION 'Invalid member invitation' USING ERRCODE='22023';
    END IF;
    digest:=sha256(convert_to(p::text,'UTF8')); verifier_hash:=sha256(convert_to(p_verifier,'UTF8'));
    SELECT i.*,l.revoked INTO prior FROM wormhole_data.invites i JOIN wormhole_data.invitation_logins l ON l.invite_id=i.id
        WHERE i.id=issuance FOR SHARE OF i,l NOWAIT;
    IF FOUND THEN
        IF prior.member_request_digest=digest AND prior.code_hash=verifier_hash AND prior.created_by=actor.actor
            AND prior.used_at IS NULL AND prior.attempts<5 AND NOT prior.revoked
            AND EXISTS(SELECT FROM wormhole_data.users u WHERE u.id=prior.user_id AND NOT u.disabled AND NOT u.is_admin)
        THEN RETURN 'published'; END IF;
        RAISE EXCEPTION 'Member invitation changed' USING ERRCODE='WH010';
    END IF;
    IF p ? 'replaces' THEN
        predecessor:=(p#>>'{replaces,inviteId}')::uuid;
        SELECT * INTO target FROM wormhole_data.pending_member_invitation(predecessor);
        IF NOT FOUND OR predecessor=issuance OR target.user_id IS DISTINCT FROM subject OR target.login_name IS DISTINCT FROM login
            OR target.display_name IS DISTINCT FROM p->>'name'
            OR sha256(target.manifest) IS DISTINCT FROM decode(p#>>'{replaces,manifestDigest}','base64')
            OR sha256(target.signed_state) IS DISTINCT FROM decode(p#>>'{replaces,stateDigest}','base64') THEN
            RAISE EXCEPTION 'Member invitation changed' USING ERRCODE='WH010';
        END IF;
        next_sequence:=target.state_sequence+1;
    END IF;
    enc_cert:=p->'encryption'; sign_cert:=p->'signing';
    enc_key:=(enc_cert#>>'{key,id}')::uuid; sign_key:=(sign_cert#>>'{key,id}')::uuid;
    authority:=jsonb_build_object('id',actor.organisation_signer,'version',actor.organisation_version);
    manifest:=decode(p->>'manifest','base64'); body:=convert_from(manifest,'UTF8')::jsonb;
    state:=decode(p->>'signedState','base64'); state_json:=convert_from(state,'UTF8')::jsonb;
    IF enc_key IS NULL OR sign_key IS NULL OR enc_key=sign_key OR invite->>'keyId' IS DISTINCT FROM enc_key::text
        OR invite->>'keyVersion' IS DISTINCT FROM '1' OR body->'context' IS DISTINCT FROM invite
        OR body->>'expiresAt' IS DISTINCT FROM p->>'expiresAt' OR body->>'formatVersion' IS DISTINCT FROM '1'
        OR body->>'revision' IS DISTINCT FROM '1' OR body->'copies' IS DISTINCT FROM '[]'::jsonb OR body->'issuers' IS DISTINCT FROM '[]'::jsonb
        OR enc_cert->>'kind' IS DISTINCT FROM 'user-enc' OR sign_cert->>'kind' IS DISTINCT FROM 'user-sign'
        OR body#>>'{bootstrap,encryption}' IS DISTINCT FROM enc_cert->>'publicKey'
        OR body#>>'{bootstrap,signing}' IS DISTINCT FROM sign_cert->>'publicKey'
        OR state_json->>'workspaceId' IS DISTINCT FROM '{{WORKSPACE_ID}}' OR state_json->>'userId' IS DISTINCT FROM subject::text
        OR state_json->>'sequence' IS DISTINCT FROM next_sequence::text OR state_json->>'active' IS DISTINCT FROM 'true'
        OR state_json->'encryption' IS DISTINCT FROM enc_cert->'key' OR state_json->'signing' IS DISTINCT FROM sign_cert->'key'
        OR state_json->'signer' IS DISTINCT FROM authority THEN
        RAISE EXCEPTION 'Invalid member certification' USING ERRCODE='22023';
    END IF;
    IF predecessor IS NULL THEN
        INSERT INTO wormhole_data.users(id,login_name,name,is_admin) VALUES(subject,login,nullif(p->>'name',''),false)
            ON CONFLICT (login_name) DO NOTHING;
        IF NOT FOUND THEN RAISE EXCEPTION 'Member login already exists' USING ERRCODE='WH010'; END IF;
    END IF;
    FOR cert IN SELECT * FROM jsonb_array_elements(jsonb_build_array(enc_cert,sign_cert)) LOOP
        IF cert->>'workspaceId' IS DISTINCT FROM '{{WORKSPACE_ID}}' OR cert->>'userId' IS DISTINCT FROM subject::text
            OR cert#>>'{key,version}' IS DISTINCT FROM '1' OR cert->>'revision' IS DISTINCT FROM '1'
            OR cert->'signer' IS DISTINCT FROM authority OR octet_length(decode(cert->>'publicKey','base64')) IS DISTINCT FROM 32
            OR octet_length(decode(cert->>'signature','base64')) IS DISTINCT FROM 64 THEN
            RAISE EXCEPTION 'Invalid member certificate' USING ERRCODE='22023';
        END IF;
        INSERT INTO wormhole_data.keys(key_id,key_version,kind,owner_id,suite,status,public_key,
            cert_signer_key_id,cert_signer_key_version,cert_revision,cert_signature)
        VALUES((cert#>>'{key,id}')::uuid,1,cert->>'kind',subject,CASE WHEN cert->>'kind'='user-enc' THEN 2 ELSE 1 END,
            'pending',decode(cert->>'publicKey','base64'),actor.organisation_signer,actor.organisation_version,1,decode(cert->>'signature','base64'));
    END LOOP;
    IF predecessor IS NULL THEN
        INSERT INTO wormhole_data.user_key_states(user_id,state_sequence,signed_state) VALUES(subject,1,state);
    ELSE
        UPDATE wormhole_data.user_key_states SET state_sequence=next_sequence,signed_state=state WHERE user_id=subject;
        UPDATE wormhole_data.keys SET status='retired' WHERE (key_id,key_version) IN
            ((target.encryption_id,1),(target.signing_id,1));
    END IF;
    INSERT INTO wormhole_data.invites(id,user_id,kind,code_hash,created_by,expires_at,bootstrap_enc_key_id,bootstrap_enc_key_version,
        bootstrap_sign_key_id,bootstrap_sign_key_version,bootstrap_envelope,manifest,manifest_revision,member_request_digest)
    VALUES(issuance,subject,'invite',verifier_hash,actor.actor,expiry,enc_key,1,sign_key,1,decode(p->>'bootstrap','base64'),manifest,1,digest);
    PERFORM wormhole_data.provision_invitation_login(issuance,p_verifier);
    IF predecessor IS NOT NULL THEN
        PERFORM wormhole_data.revoke_invitation_login(predecessor);
        UPDATE wormhole_data.invites SET superseded_by=issuance,bootstrap_envelope=NULL WHERE id=predecessor;
    END IF;
    PERFORM wormhole_data.audit_server_ca(actor.actor,actor.session_id,actor.app_version,
        CASE WHEN predecessor IS NULL THEN 'issue_member_invitation' ELSE 'reissue_member_invitation' END,'success');
    RETURN 'published';
END
$publish$;

CREATE OR REPLACE FUNCTION wormhole_api_v1.admin_invitations(p_capability bytea,p_after uuid)
RETURNS TABLE(workspace_id uuid,user_id uuid,device_id uuid,payload jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' SET statement_timeout='15s' SET timezone='UTC' AS $invitations$
DECLARE actor record; result jsonb;
BEGIN
    IF p_after='00000000-0000-0000-0000-000000000000'::uuid THEN
        RAISE EXCEPTION 'Invalid invitation cursor' USING ERRCODE='22023';
    END IF;
    SELECT * INTO STRICT actor FROM wormhole_data.require_device(p_capability);
    IF NOT EXISTS(SELECT FROM wormhole_data.users u WHERE u.id=actor.user_id AND u.is_admin AND NOT u.disabled)
        OR NOT EXISTS(SELECT FROM wormhole_data.current_connection_tls() tls WHERE tls.ssl) THEN
        RETURN QUERY SELECT '{{WORKSPACE_ID}}'::uuid,actor.user_id,actor.device_id,NULL::jsonb;
        RETURN;
    END IF;
    SELECT jsonb_agg(jsonb_build_array(x.id,x.login_name,x.name,x.status,
        to_char(x.expires_at,'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ORDER BY x.id)
    INTO result FROM (
        SELECT i.id,u.login_name,coalesce(u.name,'') AS name,i.expires_at,
            CASE WHEN u.disabled THEN 'suspended'
                 WHEN i.superseded_by IS NOT NULL THEN 'superseded'
                 WHEN i.used_at IS NOT NULL THEN
                    CASE WHEN EXISTS(SELECT FROM wormhole_data.devices d
                        JOIN wormhole_data.device_confirmations c ON c.device_id=d.id
                        WHERE d.user_id=u.id AND d.status='active') THEN 'active' ELSE 'redeemed' END
                 WHEN i.expires_at<=statement_timestamp() THEN 'expired'
                 WHEN i.attempts>=5 THEN 'locked'
                 WHEN EXISTS(SELECT FROM wormhole_data.user_enrollments e WHERE e.user_id=u.id) THEN 'superseded'
                 ELSE 'pending' END AS status
        FROM wormhole_data.invites i JOIN wormhole_data.users u ON u.id=i.user_id
        WHERE i.kind='invite' AND (p_after IS NULL OR i.id>p_after)
        ORDER BY i.id LIMIT 26
    ) x;
    RETURN QUERY SELECT '{{WORKSPACE_ID}}'::uuid,actor.user_id,actor.device_id,coalesce(result,'[]'::jsonb);
END
$invitations$;

{{WEB_SUSPENSION_RESTORE_DEFINITION}}
UPDATE wormhole_data.workspace_meta SET schema_version=104 WHERE singleton;
COMMIT;

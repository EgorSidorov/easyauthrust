-- Bootstrap a new, empty PostgreSQL database once. No accounts or credentials are seeded.
BEGIN;

CREATE TABLE public.app_email (
    id bigint NOT NULL,
    email character varying(255),
    token character varying(255),
    token_expiry bigint,
    validated_email boolean,
    verified_address character varying(255),
    user_id uuid
);

CREATE SEQUENCE public.app_email_seq INCREMENT BY 50;

CREATE TABLE public.app_user (
    id uuid NOT NULL,
    birthday date,
    first_name character varying(100),
    language character varying(255),
    last_name character varying(100),
    nick_name character varying(100),
    sex character(1),
    sur_name character varying(100),
    technical_account boolean
);

CREATE TABLE public.authority (
    id bigint NOT NULL,
    authority character varying(255)
);

CREATE SEQUENCE public.authority_seq INCREMENT BY 50;

CREATE TABLE public.authority_to_role (
    id bigint NOT NULL,
    authority_id bigint,
    role_id bigint
);

CREATE SEQUENCE public.authority_to_role_seq INCREMENT BY 50;

CREATE TABLE public.avatar (
    id bigint NOT NULL,
    avatar bytea,
    user_id uuid
);

CREATE SEQUENCE public.avatar_seq INCREMENT BY 50;

CREATE TABLE public.banned_users (
    id bigint NOT NULL,
    reason character varying(255),
    user_id uuid
);

CREATE SEQUENCE public.banned_users_seq INCREMENT BY 50;

CREATE TABLE public.jwt_token (
    id bigint NOT NULL,
    expired_date_time timestamp(6) without time zone,
    refresh_token character varying(255),
    session_id uuid,
    user_id uuid
);

CREATE SEQUENCE public.jwt_token_seq INCREMENT BY 50;

CREATE TABLE public.login_password (
    id bigint NOT NULL,
    login character varying(255) NOT NULL,
    password character varying(255),
    user_id uuid
);

CREATE SEQUENCE public.login_password_seq INCREMENT BY 50;

CREATE TABLE public.online_info (
    id bigint NOT NULL,
    last_online_time timestamp(6) without time zone,
    user_id uuid
);

CREATE SEQUENCE public.online_info_seq INCREMENT BY 50;

CREATE TABLE public.restore_login_password (
    id bigint NOT NULL,
    expired_token_date timestamp(6) without time zone,
    token character varying(255),
    user_id uuid
);

CREATE SEQUENCE public.restore_login_password_seq INCREMENT BY 50;

CREATE TABLE public.role (
    id bigint NOT NULL,
    role character varying(255)
);

CREATE SEQUENCE public.role_seq INCREMENT BY 50;

CREATE TABLE public.role_to_user (
    id bigint NOT NULL,
    role_id bigint,
    user_id uuid
);

CREATE SEQUENCE public.role_to_user_seq INCREMENT BY 50;

CREATE TABLE public.second_factor_entity (
    id bigint NOT NULL,
    provider character varying(255),
    secret character varying(255),
    username character varying(255),
    user_id uuid
);

CREATE SEQUENCE public.second_factor_entity_seq INCREMENT BY 50;

CREATE TABLE public.social (
    id bigint NOT NULL,
    social_id character varying(255),
    social_name character varying(255),
    user_id uuid
);

CREATE SEQUENCE public.social_seq INCREMENT BY 50;

CREATE TABLE public.user_avatar_status (
    user_id uuid NOT NULL,
    has_avatar boolean NOT NULL
);

ALTER TABLE ONLY public.app_email
    ADD CONSTRAINT app_email_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.app_user
    ADD CONSTRAINT app_user_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.authority
    ADD CONSTRAINT authority_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.authority_to_role
    ADD CONSTRAINT authority_to_role_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.avatar
    ADD CONSTRAINT avatar_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.banned_users
    ADD CONSTRAINT banned_users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.jwt_token
    ADD CONSTRAINT jwt_token_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.login_password
    ADD CONSTRAINT login_password_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.online_info
    ADD CONSTRAINT online_info_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.restore_login_password
    ADD CONSTRAINT restore_login_password_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.role
    ADD CONSTRAINT role_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.role_to_user
    ADD CONSTRAINT role_to_user_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.second_factor_entity
    ADD CONSTRAINT second_factor_entity_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.social
    ADD CONSTRAINT social_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.jwt_token
    ADD UNIQUE (refresh_token);

ALTER TABLE ONLY public.online_info
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.social
    ADD UNIQUE (user_id, social_name);

ALTER TABLE ONLY public.banned_users
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.login_password
    ADD UNIQUE (login);

ALTER TABLE ONLY public.app_user
    ADD UNIQUE (nick_name);

ALTER TABLE ONLY public.app_email
    ADD UNIQUE (token);

ALTER TABLE ONLY public.restore_login_password
    ADD UNIQUE (token);

ALTER TABLE ONLY public.second_factor_entity
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.app_email
    ADD UNIQUE (verified_address);

ALTER TABLE ONLY public.login_password
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.jwt_token
    ADD UNIQUE (session_id);

ALTER TABLE ONLY public.avatar
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.app_email
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.social
    ADD UNIQUE (social_name, social_id);

ALTER TABLE ONLY public.restore_login_password
    ADD UNIQUE (user_id);

ALTER TABLE ONLY public.user_avatar_status
    ADD CONSTRAINT user_avatar_status_pkey PRIMARY KEY (user_id);

ALTER TABLE ONLY public.social
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.online_info
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.banned_users
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.role_to_user
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.login_password
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.restore_login_password
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.role_to_user
    ADD FOREIGN KEY (role_id) REFERENCES public.role(id);

ALTER TABLE ONLY public.app_email
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.avatar
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.authority_to_role
    ADD FOREIGN KEY (role_id) REFERENCES public.role(id);

ALTER TABLE ONLY public.second_factor_entity
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

ALTER TABLE ONLY public.authority_to_role
    ADD FOREIGN KEY (authority_id) REFERENCES public.authority(id);

ALTER TABLE ONLY public.jwt_token
    ADD FOREIGN KEY (user_id) REFERENCES public.app_user(id);

CREATE INDEX jwt_user_idx ON public.jwt_token (user_id);
CREATE INDEX jwt_expiry_idx ON public.jwt_token (expired_date_time);

COMMIT;

-- Jalankan sekali di Neon SQL Editor (setara dengan migration Laravel)
create table if not exists network_traffics (
    id bigserial primary key,
    destination_port integer not null,
    source_ip varchar(255),
    flow_duration double precision not null,
    prediction varchar(255) not null,
    country varchar(255),
    confidence decimal(5,4) not null,
    severity_level varchar(255) not null,
    is_attack boolean not null,
    raw_features text not null,
    latitude decimal(10,8),
    longitude decimal(11,8),
    detected_at timestamp not null,
    created_at timestamp,
    updated_at timestamp
);

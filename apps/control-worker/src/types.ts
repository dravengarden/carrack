export interface Env {
    CONTROL_DB: D1Database;
    CONTROL_API_TOKEN: string;
    ACCESS_TEAM_DOMAIN?: string;
    ACCESS_POLICY_AUD?: string;
    ACCESS_OPERATOR_SUBJECTS?: string;
    ENROLLMENT_DERIVATION_KEY: string;
    CARRACK_ENVIRONMENT: string;
}

export interface StoragePool {
    storage_pool_id: string;
    name: string;
    bucket_name: string;
    location_hint: string;
    jurisdiction: string | null;
    failure_domain: string;
    source_region: string;
    preference: number;
}

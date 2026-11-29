-- FIXTURE-RULES: DB_COUPON_NO_UNIQUE
-- PostgreSQL. Redemption tables need a UNIQUE that stops the same coupon being redeemed twice.
CREATE TABLE shop_coupons (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code text NOT NULL UNIQUE,
    max_uses integer NOT NULL DEFAULT 1
);

CREATE TABLE shop_coupon_redemptions ( -- EXPECT: DB_COUPON_NO_UNIQUE
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    coupon_id uuid NOT NULL REFERENCES shop_coupons(id),
    shopper_ref uuid NOT NULL,
    redeemed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE shop_voucher_usages ( -- SAFE: unique index added below
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    voucher_id uuid NOT NULL REFERENCES shop_coupons(id),
    user_id uuid NOT NULL,
    used_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ux_shop_voucher_usages ON shop_voucher_usages (voucher_id, user_id);

CREATE TABLE shop_promo_code_uses ( -- SAFE: composite constraint
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    promo_code_id uuid NOT NULL REFERENCES shop_coupons(id),
    customer_id uuid NOT NULL,
    CONSTRAINT uq_promo_use UNIQUE (promo_code_id, customer_id)
);

CREATE TABLE shop_promo_events ( -- SAFE: not a redemption table
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    promo_id uuid NOT NULL REFERENCES shop_coupons(id)
);

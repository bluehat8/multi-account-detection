// Payment signals. No SDK import: pass the already-verified webhook object.
import type { SignalInput } from "../src/signals.ts";

/**
 * Stripe: accepts a PaymentMethod (payment_method.attached), a Charge (charge.succeeded)
 * or a PaymentIntent with latest_charge expanded. Verify the webhook signature first with
 * stripe.webhooks.constructEvent(rawBody, sig, endpointSecret) — never trust an unverified body.
 * Map the Stripe customer to your user via customer metadata (e.g. metadata.user_id).
 */
export function stripeSignals(obj: any): Pick<SignalInput, "cardFingerprint" | "billing"> {
  const charge = obj?.object === "payment_intent" ? obj.latest_charge : obj;
  const card = charge?.card ?? charge?.payment_method_details?.card;
  const billing = charge?.billing_details;
  return {
    cardFingerprint: card?.fingerprint ?? null,
    billing: billing?.name ? { name: billing.name, postalCode: billing.address?.postal_code ?? "" } : null,
  };
}

/**
 * Providers without a card fingerprint (Pagadito, Tilopay, PayPal cards, local gateways):
 * use BIN + last4 + expiry from the provider's response. Weaker than a fingerprint (weight 70).
 * Never store or log the full PAN; if your server sees it, you are in PCI scope — prefer tokens.
 */
export function partialCardSignals(card: {
  bin?: string;
  last4?: string;
  expMonth?: number;
  expYear?: number;
  holderName?: string;
}): Pick<SignalInput, "cardPartial" | "billing"> {
  const ok = card.bin && card.last4 && card.expMonth && card.expYear;
  return {
    cardPartial: ok ? { bin: card.bin!, last4: card.last4!, expMonth: card.expMonth!, expYear: card.expYear! } : null,
    billing: card.holderName ? { name: card.holderName } : null,
  };
}

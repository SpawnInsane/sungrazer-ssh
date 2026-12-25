function formEncode(params, prefix = '', parts = []) {
  if (params === null || params === undefined) {
    return parts.join('&');
  }
  if (Array.isArray(params)) {
    params.forEach((item, idx) => {
      formEncode(item, `${prefix}[${idx}]`, parts);
    });
    return parts.join('&');
  }
  if (typeof params === 'object') {
    for (const [key, value] of Object.entries(params)) {
      const nextPrefix = prefix === '' ? key : `${prefix}[${key}]`;
      formEncode(value, nextPrefix, parts);
    }
    return parts.join('&');
  }
  const encoded = `${encodeURIComponent(prefix)}=${encodeURIComponent(String(params))}`;
  parts.push(encoded);
  return parts.join('&');
}

async function stripePost(env, path, params) {
  const res = await fetch(`https://api.stripe.com${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Authorization: `Bearer ${env.STRIPE_API_KEY}`
    },
    body: formEncode(params)
  });
  if (!res.ok) {
    const err = new Error(`Stripe API error: ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export function createStripeClient(env) {
  return {
    checkout: {
      sessions: {
        create: (params) => stripePost(env, '/v1/checkout/sessions', params)
      }
    },
    billingPortal: {
      sessions: {
        create: (params) => stripePost(env, '/v1/billing_portal/sessions', params)
      }
    }
  };
}

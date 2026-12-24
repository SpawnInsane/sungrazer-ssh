// Transactional email for account-key recovery, sent through Resend.
// https://resend.com/docs/api-reference/emails/send-email

const DEFAULT_FROM = 'Sungrazer Sync <noreply@sungrazer.dev>';

export function createEmailClient(env) {
  return {
    async send({ to, subject, text, html }) {
      const key = env && env.RESEND_API_KEY;
      if (!key) throw new Error('RESEND_API_KEY is not configured');
      const response = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${key}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          from: (env && env.MAIL_FROM) || DEFAULT_FROM,
          to: [to],
          subject,
          text,
          html
        })
      });
      if (!response.ok) {
        throw new Error(`Resend responded ${response.status}`);
      }
      return response.json();
    }
  };
}

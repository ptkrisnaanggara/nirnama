// site/nirnama is a link to js/src, so the demo always runs the real library.
import { detect, mask } from './nirnama/index.js';

const $ = (id) => document.getElementById(id);
const source = $('source');
const result = $('result');
const samples = {
  log: source.defaultValue,
  chat: `Halo kak, saya Sari.
KTP saya 3201235208990002
no KK 3171010101200001
WA +62 812 3456 7890
Refund ke rek BCA 1234567890 ya`,
  ai: `Buatkan surat untuk pegawai ini:
NIP 198508172010011001
BPJS 0001234567890
paspor X1234567
email sari@contoh.id`,
};

// The masked text equals the source outside the findings, so only bar lengths differ.
function maskedLength({ entity, value }) {
  if (entity !== 'EMAIL') return value.length;
  const at = value.indexOf('@');
  return Math.min(at - 1, 1) + '***'.length + value.length - at;
}

function render() {
  const text = source.value;
  const findings = detect(text);
  const partial = $('style-partial').checked && mask(text, { style: 'partial' });
  const nodes = [];
  let position = 0;
  let shift = 0;
  for (const finding of findings) {
    const { entity, start, end } = finding;
    const bar = document.createElement('mark');
    if (partial) {
      const length = maskedLength(finding);
      bar.textContent = partial.slice(start + shift, start + shift + length);
      shift += length - (end - start);
    } else {
      bar.textContent = entity;
    }
    nodes.push(text.slice(position, start), bar);
    position = end;
  }
  result.replaceChildren(...nodes, text.slice(position));
  $('count').textContent = findings.length ? `${findings.length} data disamarkan` : 'Tidak ada temuan';
}

$('samples').addEventListener('click', ({ target }) => {
  if (!target.dataset.s) return;
  source.value = samples[target.dataset.s];
  for (const button of $('samples').querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button === target));
  }
  render();
});
source.addEventListener('input', render);
$('styles').addEventListener('change', render);
$('controls').hidden = false;
render();

for (const button of document.querySelectorAll('.get button')) {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.previousElementSibling.textContent);
      button.textContent = 'Tersalin';
    } catch {
      getSelection().selectAllChildren(button.previousElementSibling);
      button.textContent = 'Terpilih';
    }
    setTimeout(() => { button.textContent = 'Salin'; }, 2000);
  });
}

import { useState } from 'react';
import CodeMirror, { EditorView } from '@uiw/react-codemirror';
import { json, jsonParseLinter } from '@codemirror/lang-json';
import { linter, lintGutter } from '@codemirror/lint';

// Loaded lazily by DetailScreen: list screens never download the editor.

const parseLinter = jsonParseLinter();

const extensions = [
  json(),
  // Red mark on broken JSON while typing. Empty text is no value, not broken JSON.
  linter(view => (view.state.doc.toString().trim() === '' ? [] : parseLinter(view))),
  lintGutter(),
  EditorView.lineWrapping,
];

/** Pretty-printed text for a JSON value; empty for null. */
function toJsonText(value: unknown): string {
  return value === null || value === undefined ? '' : JSON.stringify(value, null, 2);
}

interface JsonEditorProps {
  name: string;
  initialValue: unknown;
  readOnly: boolean;
  hasError: boolean;
}

/**
 * Code editor for a `json` field. The current text also sits in a hidden
 * textarea with `data-field`, so the form reads it like any other input;
 * the form parses it on save.
 */
export default function JsonEditor({ name, initialValue, readOnly, hasError }: JsonEditorProps) {
  const [text, setText] = useState(() => toJsonText(initialValue));
  const border = hasError ? 'border-brand-red' : readOnly ? 'border-transparent' : 'border-gray-200';

  return (
    <div className={`w-full overflow-hidden rounded-input border text-sm ${border}`}>
      <CodeMirror
        value={text}
        onChange={setText}
        extensions={extensions}
        editable={!readOnly}
        readOnly={readOnly}
        minHeight="7.5rem"
        maxHeight="26rem"
        basicSetup={{ foldGutter: false, highlightActiveLine: !readOnly }}
        aria-label={name.replace(/_/g, ' ')}
      />
      <textarea data-field={name} value={text} readOnly hidden />
    </div>
  );
}

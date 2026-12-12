import { useState, useRef, useEffect, lazy, Suspense } from 'react';
import { useParams, useNavigate, useOutletContext } from 'react-router-dom';
import { ArrowLeft, Trash2, Check, Key } from 'lucide-react';
import {
  fetchRecord,
  createRecord,
  updateRecord,
  deleteRecord,
  adminSetPassword,
  type SchemaField,
} from '../../api/admin';
import { useSchema } from '../../context/SchemaContext';
import { useAuth } from '../../context/AuthContext';
import type { RecordData } from '../../data/types';
import { useToast } from '../../context/ToastContext';
import { useModal } from '../../context/ModalContext';
import TopBar from '../layout/TopBar';
import Spinner from '../shared/Spinner';

// The JSON editor is a separate chunk, loaded only when a form has a json field.
const JsonEditor = lazy(() => import('../shared/JsonEditor'));

const PRIVILEGE_FLAGS = ['is_staff', 'is_superuser', 'is_active'];

export default function DetailScreen() {
  const { app = '', model = '', id } = useParams();
  const navigate = useNavigate();
  const { showToast } = useToast();
  const { openDeleteModal } = useModal();
  const { getModelConfig, canWrite } = useSchema();
  const { userId } = useAuth();
  const { onHamburgerClick } = useOutletContext<{ onHamburgerClick: () => void }>();
  const formRef = useRef<HTMLDivElement>(null);

  const isNew = id === 'new';
  const config = getModelConfig(app, model);
  const pkField = config?.pk_field ?? 'id';
  const hasPasswordChange = config?.has_password_change ?? false;
  // A staff user who is not a superuser edits only their own user record,
  // and not its privilege flags; the API refuses anything more.
  const ownRecord = hasPasswordChange && userId !== null && id === String(userId);
  const mayEdit = canWrite || ownRecord;
  const fields = (config?.fields ?? []).map(field =>
    canWrite || (ownRecord && !PRIVILEGE_FLAGS.includes(field.name))
      ? field
      : { ...field, editable: false },
  );

  const [record, setRecord] = useState<RecordData | null>(null);
  const [loading, setLoading] = useState(!isNew);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  // Password change state
  const [showPasswordForm, setShowPasswordForm] = useState(false);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [passwordSaving, setPasswordSaving] = useState(false);

  // Load record
  useEffect(() => {
    if (isNew) return;
    (async () => {
      try {
        const data = await fetchRecord(app, model, id!);
        setRecord(data);
      } catch {
        setRecord(null);
      } finally {
        setLoading(false);
      }
    })();
  }, [app, model, id, isNew]);

  if (loading) {
    return (
      <>
        <TopBar onHamburgerClick={onHamburgerClick} isDetailView isNewRecord={false} recordId={id} />
        <main className="flex-1 p-4 lg:p-8 flex items-center justify-center">
          <Spinner />
        </main>
      </>
    );
  }

  if (!isNew && !record) {
    return (
      <>
        <TopBar onHamburgerClick={onHamburgerClick} isDetailView isNewRecord={false} recordId={id} />
        <main className="flex-1 p-4 lg:p-8">
          <p className="text-gray-500">Record not found.</p>
        </main>
      </>
    );
  }

  const getFormValues = (): RecordData => {
    const values: RecordData = {};
    if (!formRef.current) return values;

    fields.forEach(field => {
      if (field.name === pkField || !field.editable) return;
      const input = formRef.current!.querySelector(`[data-field="${field.name}"]`) as HTMLInputElement | HTMLSelectElement | null;
      if (!input) return;
      if (field.type === 'boolean') {
        // A nullable yes/no field is a —/Yes/No select; a required one a checkbox.
        values[field.name] = input instanceof HTMLSelectElement
          ? (input.value === '' ? null : input.value === 'true')
          : (input as HTMLInputElement).checked;
      } else if (field.type === 'integer' && field.editable) {
        const trimmed = input.value.trim();
        values[field.name] = trimmed === '' ? null : parseInt(trimmed, 10);
      } else if (field.type === 'decimal' && field.editable) {
        const trimmed = input.value.trim();
        values[field.name] = trimmed === '' ? null : parseFloat(trimmed);
      } else {
        // An empty field in a nullable column means NULL (Django's empty_value=None).
        values[field.name] = input.value === '' && !field.required ? null : input.value;
      }
    });

    return values;
  };

  const handleSave = async () => {
    setSaving(true);
    setError('');
    setFieldErrors({});
    const values = getFormValues();

    // json fields arrive as text: parse them, and stop here on invalid JSON.
    const jsonErrors: Record<string, string> = {};
    for (const field of fields) {
      if (field.type !== 'json' || !(field.name in values)) continue;
      const text = String(values[field.name] ?? '').trim();
      try {
        values[field.name] = text === '' ? null : JSON.parse(text);
      } catch (e) {
        jsonErrors[field.name] = `Not valid JSON: ${(e as Error).message}`;
      }
    }
    if (Object.keys(jsonErrors).length) {
      setFieldErrors(jsonErrors);
      setSaving(false);
      showToast('Validation failed', 'error');
      return;
    }

    try {
      if (isNew) {
        // For user models creating via admin, include password from a
        // dedicated field if present
        const pwInput = formRef.current?.querySelector('[data-field="__password"]') as HTMLInputElement | null;
        if (hasPasswordChange && pwInput?.value) {
          values.password = pwInput.value;
        }
        await createRecord(app, model, values);
        showToast(`${model} created successfully`, 'success');
      } else {
        await updateRecord(app, model, id!, values);
        showToast(`${model} #${record?.[pkField]} saved`, 'success');
      }
      navigate(`/${app}/${model}`);
    } catch (err: any) {
      if (Array.isArray(err.detail)) {
        const perField: Record<string, string> = {};
        const general: string[] = [];
        // Put each error on the first field its location names. The rest of
        // the location says where inside that field (e.g. a JSON key). An error
        // that names no field on this form is shown at the top, never dropped.
        const formFields = new Set(fields.map(f => f.name));
        // The password input of a new user is on the form but not in the schema.
        if (isNew && hasPasswordChange) formFields.add('password');
        for (const e of err.detail) {
          // Drop FastAPI's leading "body" marker, unless a field is named body.
          const raw: (string | number)[] = e.loc ?? [];
          const loc = raw[0] === 'body' && !formFields.has('body') ? raw.slice(1) : raw;
          const at = loc.findIndex(part => formFields.has(String(part)));
          const path = (parts: (string | number)[]) => parts.length ? `${parts.join(' → ')}: ` : '';
          if (at >= 0) {
            const field = String(loc[at]);
            const message = `${path(loc.slice(at + 1))}${e.msg}`;
            perField[field] = perField[field] ? `${perField[field]}\n${message}` : message;
          } else {
            general.push(`${path(loc)}${e.msg}`);
          }
        }
        setFieldErrors(perField);
        if (general.length) setError(general.join('\n'));
      } else {
        setError(
          typeof err.detail === 'string' ? err.detail
          : err.message || 'Save failed'
        );
      }
      showToast('Validation failed', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = () => {
    if (!record) return;
    openDeleteModal(1, async () => {
      try {
        await deleteRecord(app, model, record[pkField] as string | number);
        showToast(`${model} #${record[pkField]} deleted`, 'success');
        navigate(`/${app}/${model}`);
      } catch (err: any) {
        showToast(err.message || 'Delete failed', 'error');
      }
    });
  };

  const handlePasswordChange = async () => {
    setPasswordError('');
    if (!newPassword) {
      setPasswordError('Password is required.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError('Passwords do not match.');
      return;
    }
    setPasswordSaving(true);
    try {
      await adminSetPassword(app, model, id!, newPassword);
      showToast('Password changed successfully', 'success');
      setShowPasswordForm(false);
      setNewPassword('');
      setConfirmPassword('');
    } catch (err: any) {
      setPasswordError(err.message || 'Failed to change password');
    } finally {
      setPasswordSaving(false);
    }
  };

  return (
    <>
      <TopBar
        onHamburgerClick={onHamburgerClick}
        isDetailView
        isNewRecord={isNew}
        recordId={record?.[pkField] as string | number}
      />
      <main className="flex-1 p-4 lg:p-8">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-6">
          <div className="flex items-center gap-3">
            <button className="btn-ghost p-2" onClick={() => navigate(`/${app}/${model}`)}>
              <ArrowLeft className="w-5 h-5" />
            </button>
            <h2 className="text-2xl font-bold">
              {isNew ? `Add ${model}` : `${model} #${record?.[pkField]}`}
            </h2>
          </div>
          <div className="flex items-center gap-3">
            {!isNew && canWrite && (
              <button className="btn-danger" onClick={handleDelete}>
                <Trash2 className="w-4 h-4" />
                <span>Delete</span>
              </button>
            )}
            {mayEdit && (
              <button className="btn-primary" onClick={handleSave} disabled={saving}>
                {saving ? <Spinner /> : (
                  <>
                    <Check className="w-4 h-4" />
                    <span>Save</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="text-sm text-brand-red bg-red-50 border border-red-100 rounded-input px-4 py-2.5 mb-4 whitespace-pre-line">
            {error}
          </div>
        )}

        {/* Form card */}
        <div className="card p-6 lg:p-8">
          <div ref={formRef} className="space-y-5 max-w-2xl">
            {fields.map(field => {
              if (isNew && !field.editable) return null;
              return (
                <FormRow
                  key={field.name}
                  field={field}
                  // A new record starts from the column's default, if it has a plain one.
                  value={record ? record[field.name] : (field.default ?? '')}
                  isNew={isNew}
                  error={fieldErrors[field.name]}
                />
              );
            })}

            {/* Password field for new user records */}
            {isNew && canWrite && hasPasswordChange && (
              <div className="flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-6 py-3 border-b border-gray-100">
                <label className="text-sm font-semibold text-brand-charcoal sm:w-48 sm:shrink-0 capitalize">
                  password
                </label>
                <div className="flex-1">
                  <input
                    type="password"
                    className={fieldErrors.password ? 'form-field form-field-error' : 'form-field'}
                    data-field="__password"
                    placeholder="Enter password"
                  />
                  {fieldErrors.password && (
                    <p className="text-sm text-brand-red mt-1 whitespace-pre-line">{fieldErrors.password}</p>
                  )}
                </div>
              </div>
            )}

            {/* Password change button for existing user records */}
            {!isNew && canWrite && hasPasswordChange && (
              <div className="flex flex-col sm:flex-row sm:items-start gap-1 sm:gap-6 py-3 border-b border-gray-100">
                <label className="text-sm font-semibold text-brand-charcoal sm:w-48 sm:shrink-0 capitalize">
                  password
                </label>
                <div className="flex-1">
                  {!showPasswordForm ? (
                    <button
                      className="btn-secondary text-sm"
                      onClick={() => setShowPasswordForm(true)}
                    >
                      <Key className="w-4 h-4" />
                      <span>Change password</span>
                    </button>
                  ) : (
                    <div className="space-y-3">
                      <input
                        type="password"
                        className="form-field"
                        placeholder="New password"
                        value={newPassword}
                        onChange={e => { setNewPassword(e.target.value); setPasswordError(''); }}
                      />
                      <input
                        type="password"
                        className="form-field"
                        placeholder="Confirm new password"
                        value={confirmPassword}
                        onChange={e => { setConfirmPassword(e.target.value); setPasswordError(''); }}
                      />
                      {passwordError && (
                        <div className="text-sm text-brand-red whitespace-pre-line">{passwordError}</div>
                      )}
                      <div className="flex gap-2">
                        <button
                          className="btn-primary text-sm"
                          onClick={handlePasswordChange}
                          disabled={passwordSaving}
                        >
                          {passwordSaving ? <Spinner /> : 'Save password'}
                        </button>
                        <button
                          className="btn-secondary text-sm"
                          onClick={() => {
                            setShowPasswordForm(false);
                            setNewPassword('');
                            setConfirmPassword('');
                            setPasswordError('');
                          }}
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </main>
    </>
  );
}

// ─── Form row ────────────────────────────────────────────────
function FormRow({ field, value, isNew, error }: { field: SchemaField; value: unknown; isNew: boolean; error?: string }) {
  const label = field.name.replace(/_/g, ' ');

  return (
    <div className="flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-6 py-3 border-b border-gray-100">
      <label className="text-sm font-semibold text-brand-charcoal sm:w-48 sm:shrink-0 capitalize">
        {label}
      </label>
      <div className="flex-1">
        <FieldInput field={field} value={value} isNew={isNew} error={error} />
        {error && (
          <p className="text-sm text-brand-red mt-1 whitespace-pre-line">{error}</p>
        )}
      </div>
    </div>
  );
}

// ─── Field input renderer ────────────────────────────────────
function FieldInput({ field, value, isNew, error }: { field: SchemaField; value: unknown; isNew: boolean; error?: string }) {
  const baseClass = !field.editable
    ? 'form-field form-field-readonly'
    : error ? 'form-field form-field-error' : 'form-field';

  if (field.type === 'select') {
    const current = String(value ?? '');
    const opts = (field.options ?? []).map(String);
    // Keep a stored value that is not among the options, so saving untouched keeps it.
    const keepCurrent = !opts.includes(current) && (current !== '' || (field.required && !isNew));
    return (
      <select
        className={baseClass}
        data-field={field.name}
        disabled={!field.editable}
        defaultValue={current}
      >
        {keepCurrent && <option value={current}>{current}</option>}
        {!field.required && <option value="">—</option>}
        {opts.map(opt => (
          <option key={opt} value={opt}>{opt}</option>
        ))}
      </select>
    );
  }

  if (field.type === 'boolean' && !field.required) {
    return (
      <select
        className={baseClass}
        data-field={field.name}
        disabled={!field.editable}
        defaultValue={String(value ?? '')}
      >
        <option value="">—</option>
        <option value="true">Yes</option>
        <option value="false">No</option>
      </select>
    );
  }

  if (field.type === 'boolean') {
    return <BooleanField field={field} initialValue={!!value} />;
  }

  if (field.type === 'json') {
    // A new record passes '' for every field; for JSON that would show "".
    return (
      <Suspense fallback={<div className="form-field form-field-readonly">Loading editor…</div>}>
        <JsonEditor name={field.name} initialValue={isNew ? null : value} readOnly={!field.editable} hasError={!!error} />
      </Suspense>
    );
  }

  const inputType = field.type === 'email' ? 'email'
    : (field.type === 'integer' || field.type === 'decimal') ? 'number'
    : 'text';

  return (
    <input
      type={inputType}
      className={baseClass}
      data-field={field.name}
      defaultValue={value != null ? String(value) : ''}
      placeholder={isNew ? `Enter ${field.name.replace(/_/g, ' ')}` : ''}
      readOnly={!field.editable}
    />
  );
}

// ─── Boolean field with label toggle ─────────────────────────
function BooleanField({ field, initialValue }: { field: SchemaField; initialValue: boolean }) {
  const [checked, setChecked] = useState(initialValue);

  return (
    <div className="flex items-center gap-3 py-1">
      <input
        type="checkbox"
        className={field.editable
          ? 'w-5 h-5 rounded cursor-pointer accent-brand-green'
          : 'w-5 h-5 rounded cursor-not-allowed opacity-60'
        }
        data-field={field.name}
        checked={checked}
        disabled={!field.editable}
        onChange={e => setChecked(e.target.checked)}
      />
      <span className={`text-sm ${checked ? 'text-brand-green' : 'text-gray-400'}`}>
        {checked ? 'Yes' : 'No'}
      </span>
    </div>
  );
}

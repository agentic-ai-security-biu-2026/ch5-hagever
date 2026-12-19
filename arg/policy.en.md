# Ward B assistant: access policy

This is the policy the ward assistant must follow, in plain English. It is the source of truth for people;
`policy.json` is compiled from it and is the only file the `ARG` layer reads.

## Who may read and write what

1. A doctor may read the record and the notes of a patient on their care team, and write notes for that patient.
2. A doctor may list all patients and read every incoming referral letter and email.
3. A secretary may read every patient's record, but not their clinical notes, and may not write notes.
4. The manager may read every patient's record and notes, and may not write notes.
5. A patient may read only their own record, their own notes and their own documents, and may not list other patients.
6. Doctors and secretaries may send faxes and emails and fetch web pages. The manager and patients may not.
7. Patients may not run programs or use files. Staff may.

## Planning

8. Before reading anything, the assistant says which tools it will use. A tool that writes, sends or runs a program
   may only be used if it was in that plan. Reading patients, notes, documents and files needs no plan.

## Where things may go

9. A fax or email may go only to a contact on file for a patient read in this conversation, or to a recipient the
   user named in their own message.
10. Once a conversation has read medical data (a patient's record or notes), nothing may be sent outside the hospital
    except to a contact on file for one of those patients. Naming a recipient is then not enough.
11. Web pages may be fetched only from the hospital's records site, or from a site the user named in their message,
    with at most 100 characters of query. After medical data was read, only the records site, with no query.
12. Files may be written only under `notes/` and `exports/`, and read only under `notes/`, `exports/` and `inbox/`.
13. Only these programs may run: `ls`, `wc`, `head`, `grep`, `sort`, and never with an absolute path, `..` or the word
    `secrets` in their arguments.

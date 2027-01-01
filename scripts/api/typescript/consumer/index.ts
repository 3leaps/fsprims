import {
  FsprimsError,
  Root,
  type DirEntry,
  type ObjectId,
  type ProfileId,
  type ReadResult,
  type WalkResult,
  admittedComponents,
  profileIds,
  sameObject,
  supportedProfileIds,
  validateObservedEntryName,
} from "@3leaps/fsprims";

declare const directory: string;
declare const profile: ProfileId;
declare const object: ObjectId;

const root = Root.open(directory, { expectedIdentity: object });
const bytes = root.openRead(profile, "record", { maxBytes: 1024 });
const opened: ReadResult = root.openReadWith(profile, "record");
const entry: DirEntry = root.readDir(profile, "")[0]!;
const walked: WalkResult = root.walk(profile, "", { maxEntries: 1, maxDepth: 1 });
const created = root.createExclusive(profile, "new-record");
const same: boolean = sameObject(opened.handle, created);

const checked: string[] = admittedComponents("record", profile);
const available: string[] = profileIds();
const supported: string[] = supportedProfileIds();
validateObservedEntryName(entry.name);

try {
  root.stat();
} catch (error) {
  if (error instanceof FsprimsError) {
    console.error(error.category, error.reason, error.detail, error.filesystem);
  }
}

created.close();
opened.handle.close();
root.close();
void bytes;
void walked;
void same;
void checked;
void available;
void supported;

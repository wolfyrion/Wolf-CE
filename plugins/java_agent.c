// Wolf CE's helper for Java games (platform/linux/jvm_attach): a JVMTI agent
// the JVM loads on request (the attach "load" command). Each load runs one
// command and writes its answer to a file Wolf CE names; the library stays
// loaded, so its object tags (JVMTI tags, which follow an object when the
// collector moves it) keep naming the same objects from one command to the
// next.
//
// Options: "<answer file>\n<command>\n<class>\n<arg>\n<arg>", the class as
// Java writes it ("com.game.Player", "Game$Hero").
//
//   fields  <class>                   F name signature static declaring-class
//   objects <class> <limit>           O tag, then V name signature value per instance
//                                     field; S name signature value per static
//   set     <class> <tag|static> <field> <value>
//   freeze  <class> <tag|static|all> <field> <value>
//                                     keeps setting it, ten times a second, on the
//                                     helper's own thread ("all": every live object
//                                     of the class when frozen); freezing it again
//                                     changes the value
//   unfreeze <class> <tag|static|all> <field>
//   frozen                            Z class target field value per frozen value
//
// Answer lines are tab separated; "E message" reports an error. Values: whole
// numbers, floats and doubles, true/false, chars as numbers, strings in
// quotes (cut at 200 characters), other objects as their class, or null.
#include <jni.h>
#include <jvmti.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_OPTIONS 1024
#define MAX_OBJECTS 4096
#define MAX_FIELDS 512

static jvmtiEnv* jvmti;
static jlong nextTag = 0x57434500000001LL;   // Wolf CE's tags, far from other agents' small ones

typedef struct {
    jlong tags[MAX_OBJECTS];
    jint count;
} Found;

static jint JNICALL tagObject(jlong classTag, jlong size, jlong* tag, jint length, void* data) {
    (void)classTag; (void)size; (void)length;
    Found* found = (Found*)data;
    if (found->count >= MAX_OBJECTS) return JVMTI_VISIT_ABORT;
    if (*tag == 0) *tag = nextTag++;
    found->tags[found->count++] = *tag;
    return JVMTI_VISIT_OBJECTS;
}

// "com.game.Player" -> "Lcom/game/Player;"
static void signatureOf(const char* name, char* out, size_t size) {
    size_t n = 0;
    if (size < 3) { out[0] = 0; return; }
    out[n++] = 'L';
    for (const char* c = name; *c && n + 2 < size; ++c) out[n++] = *c == '.' ? '/' : *c;
    out[n++] = ';';
    out[n] = 0;
}

static jclass findClass(JNIEnv* jni, const char* name) {
    char wanted[512];
    signatureOf(name, wanted, sizeof wanted);
    jint count = 0;
    jclass* classes = NULL;
    if ((*jvmti)->GetLoadedClasses(jvmti, &count, &classes) != JVMTI_ERROR_NONE) return NULL;
    jclass found = NULL;
    for (jint i = 0; i < count; ++i) {
        char* signature = NULL;
        if (!found && (*jvmti)->GetClassSignature(jvmti, classes[i], &signature, NULL) == JVMTI_ERROR_NONE && signature &&
            strcmp(signature, wanted) == 0)
            found = (jclass)(*jni)->NewLocalRef(jni, classes[i]);
        if (signature) (*jvmti)->Deallocate(jvmti, (unsigned char*)signature);
        (*jni)->DeleteLocalRef(jni, classes[i]);
    }
    (*jvmti)->Deallocate(jvmti, (unsigned char*)classes);
    return found;
}

typedef struct {
    jfieldID id;
    char name[128];
    char signature[256];
    char owner[256];
    int isStatic;
    jclass klass;   // the declaring class (a local reference)
} Field;

// The class's fields and its superclasses', the class's own first.
static int classFields(JNIEnv* jni, jclass klass, Field* out, int max) {
    int n = 0;
    jclass current = (jclass)(*jni)->NewLocalRef(jni, klass);
    for (int depth = 0; current && depth < 32; ++depth) {
        jint count = 0;
        jfieldID* ids = NULL;
        char* owner = NULL;
        (*jvmti)->GetClassSignature(jvmti, current, &owner, NULL);
        if ((*jvmti)->GetClassFields(jvmti, current, &count, &ids) == JVMTI_ERROR_NONE) {
            for (jint i = 0; i < count && n < max; ++i) {
                char *name = NULL, *signature = NULL;
                jint modifiers = 0;
                if ((*jvmti)->GetFieldName(jvmti, current, ids[i], &name, &signature, NULL) != JVMTI_ERROR_NONE) continue;
                (*jvmti)->GetFieldModifiers(jvmti, current, ids[i], &modifiers);
                Field* f = &out[n++];
                f->id = ids[i];
                snprintf(f->name, sizeof f->name, "%s", name ? name : "");
                snprintf(f->signature, sizeof f->signature, "%s", signature ? signature : "");
                snprintf(f->owner, sizeof f->owner, "%s", owner ? owner : "");
                f->isStatic = (modifiers & 0x0008) != 0;
                f->klass = (jclass)(*jni)->NewLocalRef(jni, current);
                if (name) (*jvmti)->Deallocate(jvmti, (unsigned char*)name);
                if (signature) (*jvmti)->Deallocate(jvmti, (unsigned char*)signature);
            }
            (*jvmti)->Deallocate(jvmti, (unsigned char*)ids);
        }
        if (owner) (*jvmti)->Deallocate(jvmti, (unsigned char*)owner);
        jclass parent = (*jni)->GetSuperclass(jni, current);
        (*jni)->DeleteLocalRef(jni, current);
        current = parent;
    }
    if (current) (*jni)->DeleteLocalRef(jni, current);
    return n;
}

static void printValue(JNIEnv* jni, FILE* out, const Field* f, jobject object) {
    const int st = f->isStatic;
    jclass k = f->klass;
    switch (f->signature[0]) {
        case 'Z': fprintf(out, "%s", (st ? (*jni)->GetStaticBooleanField(jni, k, f->id) : (*jni)->GetBooleanField(jni, object, f->id)) ? "true" : "false"); return;
        case 'B': fprintf(out, "%d", (int)(st ? (*jni)->GetStaticByteField(jni, k, f->id) : (*jni)->GetByteField(jni, object, f->id))); return;
        case 'C': fprintf(out, "%d", (int)(st ? (*jni)->GetStaticCharField(jni, k, f->id) : (*jni)->GetCharField(jni, object, f->id))); return;
        case 'S': fprintf(out, "%d", (int)(st ? (*jni)->GetStaticShortField(jni, k, f->id) : (*jni)->GetShortField(jni, object, f->id))); return;
        case 'I': fprintf(out, "%d", (int)(st ? (*jni)->GetStaticIntField(jni, k, f->id) : (*jni)->GetIntField(jni, object, f->id))); return;
        case 'J': fprintf(out, "%lld", (long long)(st ? (*jni)->GetStaticLongField(jni, k, f->id) : (*jni)->GetLongField(jni, object, f->id))); return;
        case 'F': fprintf(out, "%.9g", (double)(st ? (*jni)->GetStaticFloatField(jni, k, f->id) : (*jni)->GetFloatField(jni, object, f->id))); return;
        case 'D': fprintf(out, "%.17g", st ? (*jni)->GetStaticDoubleField(jni, k, f->id) : (*jni)->GetDoubleField(jni, object, f->id)); return;
        default: break;
    }
    jobject value = st ? (*jni)->GetStaticObjectField(jni, k, f->id) : (*jni)->GetObjectField(jni, object, f->id);
    if (!value) { fprintf(out, "null"); return; }
    if (strcmp(f->signature, "Ljava/lang/String;") == 0) {
        const char* text = (*jni)->GetStringUTFChars(jni, (jstring)value, NULL);
        fputc('"', out);
        for (int i = 0; text && text[i] && i < 200; ++i) fputc(text[i] == '\t' || text[i] == '\n' || text[i] == '\r' ? ' ' : text[i], out);
        fputc('"', out);
        if (text) (*jni)->ReleaseStringUTFChars(jni, (jstring)value, text);
    } else {
        jclass of = (*jni)->GetObjectClass(jni, value);
        char* signature = NULL;
        if (of && (*jvmti)->GetClassSignature(jvmti, of, &signature, NULL) == JVMTI_ERROR_NONE && signature) {
            fprintf(out, "%s", signature);
            (*jvmti)->Deallocate(jvmti, (unsigned char*)signature);
        } else {
            fprintf(out, "object");
        }
        if (of) (*jni)->DeleteLocalRef(jni, of);
    }
    (*jni)->DeleteLocalRef(jni, value);
}

static int setValue(JNIEnv* jni, const Field* f, jobject object, const char* text) {
    const int st = f->isStatic;
    jclass k = f->klass;
    char* end = NULL;
    switch (f->signature[0]) {
        case 'Z': {
            const jboolean v = strcmp(text, "true") == 0 || strcmp(text, "1") == 0;
            if (st) (*jni)->SetStaticBooleanField(jni, k, f->id, v); else (*jni)->SetBooleanField(jni, object, f->id, v);
            return 1;
        }
        case 'B': case 'C': case 'S': case 'I': case 'J': {
            const long long v = strtoll(text, &end, 0);
            if (!end || *end) return 0;
            switch (f->signature[0]) {
                case 'B': if (st) (*jni)->SetStaticByteField(jni, k, f->id, (jbyte)v); else (*jni)->SetByteField(jni, object, f->id, (jbyte)v); break;
                case 'C': if (st) (*jni)->SetStaticCharField(jni, k, f->id, (jchar)v); else (*jni)->SetCharField(jni, object, f->id, (jchar)v); break;
                case 'S': if (st) (*jni)->SetStaticShortField(jni, k, f->id, (jshort)v); else (*jni)->SetShortField(jni, object, f->id, (jshort)v); break;
                case 'I': if (st) (*jni)->SetStaticIntField(jni, k, f->id, (jint)v); else (*jni)->SetIntField(jni, object, f->id, (jint)v); break;
                default: if (st) (*jni)->SetStaticLongField(jni, k, f->id, (jlong)v); else (*jni)->SetLongField(jni, object, f->id, (jlong)v); break;
            }
            return 1;
        }
        case 'F': case 'D': {
            const double v = strtod(text, &end);
            if (!end || *end) return 0;
            if (f->signature[0] == 'F') {
                if (st) (*jni)->SetStaticFloatField(jni, k, f->id, (jfloat)v); else (*jni)->SetFloatField(jni, object, f->id, (jfloat)v);
            } else {
                if (st) (*jni)->SetStaticDoubleField(jni, k, f->id, v); else (*jni)->SetDoubleField(jni, object, f->id, v);
            }
            return 1;
        }
        default: return 0;   // objects and strings are not set
    }
}

// The live objects of a class, after a collection, tagged for later commands.
static jint liveObjects(JNIEnv* jni, jclass klass, jint limit, jobject** objects, jlong** tags) {
    (void)jni;
    static Found found;
    found.count = 0;
    (*jvmti)->ForceGarbageCollection(jvmti);
    jvmtiHeapCallbacks callbacks;
    memset(&callbacks, 0, sizeof callbacks);
    callbacks.heap_iteration_callback = tagObject;
    if ((*jvmti)->IterateThroughHeap(jvmti, 0, klass, &callbacks, &found) != JVMTI_ERROR_NONE) return -1;
    jint count = 0;
    jint wanted = found.count < limit ? found.count : limit;
    if (wanted <= 0) return 0;
    if ((*jvmti)->GetObjectsWithTags(jvmti, wanted, found.tags, &count, objects, tags) != JVMTI_ERROR_NONE) return -1;
    return count;
}

// ── Frozen values: kept set by the helper's own thread ──────────────────────

#define MAX_FROZEN 64
#define MAX_FROZEN_OBJECTS 64
typedef struct {
    int used;
    char cls[256], target[32], field[128], value[64];
    Field info;                        // its klass is a global reference
    jweak objects[MAX_FROZEN_OBJECTS]; // weak: a frozen object may still be collected
    int objectCount;
} Frozen;
static Frozen frozen[MAX_FROZEN];
static jrawMonitorID frozenLock;
static int freezerStarted;

static void JNICALL freezer(jvmtiEnv* env, JNIEnv* jni, void* arg) {
    (void)arg;
    for (;;) {
        (*env)->RawMonitorEnter(env, frozenLock);
        for (int i = 0; i < MAX_FROZEN; ++i) {
            Frozen* f = &frozen[i];
            if (!f->used) continue;
            if (f->info.isStatic) { setValue(jni, &f->info, NULL, f->value); continue; }
            for (int o = 0; o < f->objectCount; ++o) {
                jobject object = (*jni)->NewLocalRef(jni, f->objects[o]);
                if (object) { setValue(jni, &f->info, object, f->value); (*jni)->DeleteLocalRef(jni, object); }
            }
        }
        if ((*jni)->ExceptionCheck(jni)) (*jni)->ExceptionClear(jni);
        (*env)->RawMonitorWait(env, frozenLock, 100);
        (*env)->RawMonitorExit(env, frozenLock);
    }
}

static int startFreezer(JNIEnv* jni) {
    if (freezerStarted) return 1;
    if ((*jvmti)->CreateRawMonitor(jvmti, "wolfce-freeze", &frozenLock) != JVMTI_ERROR_NONE) return 0;
    jclass threadClass = (*jni)->FindClass(jni, "java/lang/Thread");
    jmethodID init = threadClass ? (*jni)->GetMethodID(jni, threadClass, "<init>", "(Ljava/lang/String;)V") : NULL;
    jstring name = (*jni)->NewStringUTF(jni, "Wolf CE freeze");
    jobject thread = init && name ? (*jni)->NewObject(jni, threadClass, init, name) : NULL;
    if (!thread || (*jvmti)->RunAgentThread(jvmti, thread, freezer, NULL, JVMTI_THREAD_MIN_PRIORITY) != JVMTI_ERROR_NONE) {
        if ((*jni)->ExceptionCheck(jni)) (*jni)->ExceptionClear(jni);
        return 0;
    }
    freezerStarted = 1;
    return 1;
}

static void freeFrozen(JNIEnv* jni, Frozen* f) {
    for (int o = 0; o < f->objectCount; ++o) (*jni)->DeleteWeakGlobalRef(jni, f->objects[o]);
    if (f->info.klass) (*jni)->DeleteGlobalRef(jni, f->info.klass);
    memset(f, 0, sizeof *f);
}

static Frozen* findFrozen(const char* cls, const char* target, const char* field) {
    for (int i = 0; i < MAX_FROZEN; ++i)
        if (frozen[i].used && strcmp(frozen[i].cls, cls) == 0 && strcmp(frozen[i].target, target) == 0 &&
            strcmp(frozen[i].field, field) == 0)
            return &frozen[i];
    return NULL;
}

static jint liveObjects(JNIEnv* jni, jclass klass, jint limit, jobject** objects, jlong** tags);

static void runFreeze(JNIEnv* jni, FILE* out, char** words, int n, jclass klass, Field* fields, int count) {
    const int unfreeze = strcmp(words[0], "unfreeze") == 0;
    if (n < (unfreeze ? 4 : 5)) { fprintf(out, "E\tmissing arguments\n"); return; }
    const char *cls = words[1], *target = words[2], *name = words[3];
    const int wantStatic = strcmp(target, "static") == 0, all = strcmp(target, "all") == 0;
    (*jvmti)->RawMonitorEnter(jvmti, frozenLock);
    Frozen* f = findFrozen(cls, target, name);
    if (unfreeze) {
        if (f) freeFrozen(jni, f);
        (*jvmti)->RawMonitorExit(jvmti, frozenLock);
        fprintf(out, f ? "OK\n" : "E\tnot frozen\n");
        return;
    }
    const Field* field = NULL;
    for (int i = 0; i < count && !field; ++i)
        if (strcmp(fields[i].name, name) == 0 && fields[i].isStatic == wantStatic) field = &fields[i];
    if (!field || field->signature[1] != 0 || field->signature[0] == 'L' || field->signature[0] == '[') {
        (*jvmti)->RawMonitorExit(jvmti, frozenLock);
        fprintf(out, field ? "E\tonly numbers and booleans can be frozen\n" : "E\tno field %s\n", name);
        return;
    }
    if (f) {   // frozen already: a new value
        snprintf(f->value, sizeof f->value, "%s", words[4]);
        (*jvmti)->RawMonitorExit(jvmti, frozenLock);
        fprintf(out, "OK\n");
        return;
    }
    for (int i = 0; i < MAX_FROZEN && !f; ++i) if (!frozen[i].used) f = &frozen[i];
    if (!f) { (*jvmti)->RawMonitorExit(jvmti, frozenLock); fprintf(out, "E\ttoo many frozen values\n"); return; }
    memset(f, 0, sizeof *f);
    f->info = *field;
    f->info.klass = (jclass)(*jni)->NewGlobalRef(jni, field->klass);
    snprintf(f->cls, sizeof f->cls, "%s", cls);
    snprintf(f->target, sizeof f->target, "%s", target);
    snprintf(f->field, sizeof f->field, "%s", name);
    snprintf(f->value, sizeof f->value, "%s", words[4]);
    if (!wantStatic) {
        jobject* objects = NULL;
        jlong* tags = NULL;
        jint got = 0;
        if (all) got = liveObjects(jni, klass, MAX_FROZEN_OBJECTS, &objects, &tags);
        else {
            jlong tag = strtoll(target, NULL, 0);
            if (!tag || (*jvmti)->GetObjectsWithTags(jvmti, 1, &tag, &got, &objects, &tags) != JVMTI_ERROR_NONE) got = 0;
        }
        for (jint o = 0; o < got && f->objectCount < MAX_FROZEN_OBJECTS; ++o) {
            f->objects[f->objectCount++] = (*jni)->NewWeakGlobalRef(jni, objects[o]);
            (*jni)->DeleteLocalRef(jni, objects[o]);
        }
        if (objects) (*jvmti)->Deallocate(jvmti, (unsigned char*)objects);
        if (tags) (*jvmti)->Deallocate(jvmti, (unsigned char*)tags);
        if (!f->objectCount) {
            freeFrozen(jni, f);
            (*jvmti)->RawMonitorExit(jvmti, frozenLock);
            fprintf(out, "E\tno live object to freeze\n");
            return;
        }
    }
    f->used = 1;
    // Set at once, so the value is right before the next tick.
    if (f->info.isStatic) setValue(jni, &f->info, NULL, f->value);
    else for (int o = 0; o < f->objectCount; ++o) {
        jobject object = (*jni)->NewLocalRef(jni, f->objects[o]);
        if (object) { setValue(jni, &f->info, object, f->value); (*jni)->DeleteLocalRef(jni, object); }
    }
    (*jvmti)->RawMonitorExit(jvmti, frozenLock);
    fprintf(out, "OK\t%d\n", f->info.isStatic ? 1 : f->objectCount);
}

static void run(JNIEnv* jni, FILE* out, char** words, int n) {
    const char* command = words[0];
    if (strcmp(command, "frozen") == 0) {
        if (freezerStarted) {
            (*jvmti)->RawMonitorEnter(jvmti, frozenLock);
            for (int i = 0; i < MAX_FROZEN; ++i)
                if (frozen[i].used)
                    fprintf(out, "Z\t%s\t%s\t%s\t%s\n", frozen[i].cls, frozen[i].target, frozen[i].field, frozen[i].value);
            (*jvmti)->RawMonitorExit(jvmti, frozenLock);
        }
        return;
    }
    if (n < 2) { fprintf(out, "E\tno class given\n"); return; }
    jclass klass = findClass(jni, words[1]);
    if (!klass) { fprintf(out, "E\tno loaded class %s\n", words[1]); return; }
    static Field fields[MAX_FIELDS];
    const int count = classFields(jni, klass, fields, MAX_FIELDS);
    if (strcmp(command, "fields") == 0) {
        for (int i = 0; i < count; ++i)
            fprintf(out, "F\t%s\t%s\t%d\t%s\n", fields[i].name, fields[i].signature, fields[i].isStatic, fields[i].owner);
    } else if (strcmp(command, "objects") == 0) {
        const jint limit = n >= 3 ? atoi(words[2]) : 64;
        jobject* objects = NULL;
        jlong* tags = NULL;
        const jint live = liveObjects(jni, klass, limit > 0 && limit <= MAX_OBJECTS ? limit : 64, &objects, &tags);
        if (live < 0) fprintf(out, "E\tthe JVM could not list the objects\n");
        for (int i = 0; i < count; ++i) {
            if (!fields[i].isStatic) continue;
            fprintf(out, "S\t%s\t%s\t", fields[i].name, fields[i].signature);
            printValue(jni, out, &fields[i], NULL);
            fputc('\n', out);
        }
        for (jint o = 0; o < live; ++o) {
            fprintf(out, "O\t%lld\n", (long long)tags[o]);
            for (int i = 0; i < count; ++i) {
                if (fields[i].isStatic) continue;
                fprintf(out, "V\t%s\t%s\t", fields[i].name, fields[i].signature);
                printValue(jni, out, &fields[i], objects[o]);
                fputc('\n', out);
            }
            (*jni)->DeleteLocalRef(jni, objects[o]);
        }
        if (objects) (*jvmti)->Deallocate(jvmti, (unsigned char*)objects);
        if (tags) (*jvmti)->Deallocate(jvmti, (unsigned char*)tags);
    } else if (strcmp(command, "freeze") == 0 || strcmp(command, "unfreeze") == 0) {
        if (!startFreezer(jni)) fprintf(out, "E\tthe helper could not start its thread\n");
        else runFreeze(jni, out, words, n, klass, fields, count);
    } else if (strcmp(command, "set") == 0 && n >= 5) {
        const Field* field = NULL;
        const int wantStatic = strcmp(words[2], "static") == 0;
        for (int i = 0; i < count && !field; ++i)
            if (strcmp(fields[i].name, words[3]) == 0 && fields[i].isStatic == wantStatic) field = &fields[i];
        jobject object = NULL;
        jobject* objects = NULL;
        jlong* tagsOut = NULL;
        if (field && !wantStatic) {
            jlong tag = strtoll(words[2], NULL, 0);
            jint got = 0;
            if (tag && (*jvmti)->GetObjectsWithTags(jvmti, 1, &tag, &got, &objects, &tagsOut) == JVMTI_ERROR_NONE && got == 1)
                object = objects[0];
        }
        if (!field) fprintf(out, "E\tno field %s\n", words[3]);
        else if (!wantStatic && !object) fprintf(out, "E\tthat object is gone\n");
        else if (!setValue(jni, field, object, words[4])) fprintf(out, "E\tcannot set a %s to %s\n", field->signature, words[4]);
        else fprintf(out, "OK\n");
        if (object) (*jni)->DeleteLocalRef(jni, object);
        if (objects) (*jvmti)->Deallocate(jvmti, (unsigned char*)objects);
        if (tagsOut) (*jvmti)->Deallocate(jvmti, (unsigned char*)tagsOut);
    } else {
        fprintf(out, "E\tunknown command %s\n", command);
    }
    for (int i = 0; i < count; ++i) (*jni)->DeleteLocalRef(jni, fields[i].klass);
    (*jni)->DeleteLocalRef(jni, klass);
    if ((*jni)->ExceptionCheck(jni)) (*jni)->ExceptionClear(jni);
}

JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM* vm, char* options, void* reserved) {
    (void)reserved;
    if (!options) return 1;
    char text[MAX_OPTIONS + 1];
    snprintf(text, sizeof text, "%s", options);
    char* words[6] = {0};
    int n = 0;
    for (char* save = NULL, *word = strtok_r(text, "\n", &save); word && n < 6; word = strtok_r(NULL, "\n", &save)) words[n++] = word;
    if (n < 2 || words[0][0] != '/') return 1;
    FILE* out = fopen(words[0], "wx");   // a new file only: never one that is there
    if (!out) return 2;
    JNIEnv* jni = NULL;
    if ((*vm)->GetEnv(vm, (void**)&jni, JNI_VERSION_1_6) != JNI_OK) { fprintf(out, "E\tno JNI\n"); fclose(out); return 3; }
    if (!jvmti) {
        jvmtiEnv* env = NULL;
        if ((*vm)->GetEnv(vm, (void**)&env, JVMTI_VERSION_1_1) != JNI_OK) { fprintf(out, "E\tno JVMTI\n"); fclose(out); return 4; }
        jvmtiCapabilities wanted;
        memset(&wanted, 0, sizeof wanted);
        wanted.can_tag_objects = 1;
        if ((*env)->AddCapabilities(env, &wanted) != JVMTI_ERROR_NONE) { fprintf(out, "E\tthe JVM cannot tag objects\n"); fclose(out); return 5; }
        jvmti = env;
    }
    (*jni)->PushLocalFrame(jni, 1024);
    run(jni, out, words + 1, n - 1);
    (*jni)->PopLocalFrame(jni, NULL);
    fprintf(out, "END\n");
    fclose(out);
    return 0;
}

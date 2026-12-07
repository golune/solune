#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SoluneSession SoluneSession;

typedef struct {
    const unsigned char *pointer;
    size_t length;
} SoluneBytes;

typedef struct {
    uint32_t memory_kib, iterations, lanes;
} SoluneCost;

typedef struct {
    unsigned char challenge[32];
    uint8_t flags, slot;
} SoluneHardwareSpec;

typedef struct {
    SoluneHardwareSpec spec;
    unsigned char response[20];
} SoluneHardwareKey;

enum SoluneField { Title, Account, Target, PublicData, Folder, Tags, Secret, Auxiliary, Notes,
                   SoluneFieldCount };

typedef struct {
    uint64_t id;
    int64_t created, modified, accessed, expiration;
    uint8_t kind, status, favorite;
    SoluneBytes fields[SoluneFieldCount];
} SoluneEntry;

typedef struct {
    size_t row;
    SoluneBytes name, data;
    uint8_t kind;
} SoluneImportResource;

typedef struct {
    size_t row;
    SoluneEntry view;
} SoluneImportRevision;

typedef struct {
    const SoluneImportResource *resources;
    size_t resource_count;
    const SoluneImportRevision *revisions;
    size_t revision_count;
} SoluneImportDetails;

const char *solune_init(void);
void solune_shutdown(void);
const char *solune_open(const char *, SoluneBytes, const char *, bool, SoluneCost, SoluneSession **);
const char *solune_open_with_hardware(const char *, SoluneBytes, const char *,
    const SoluneHardwareKey *, bool, SoluneCost, SoluneSession **);
void solune_close(SoluneSession *);
void solune_cost(const SoluneSession *, SoluneCost *);
bool solune_pinned(const SoluneSession *);
const char *solune_save(SoluneSession *, bool *);
const char *solune_rotate(SoluneSession *, SoluneBytes, const char *, SoluneCost, bool *);
const char *solune_rotate_with_hardware(SoluneSession *, SoluneBytes, const char *,
    const SoluneHardwareKey *, SoluneCost, bool *);
const char *solune_hardware_probe(const char *, SoluneHardwareSpec *, bool *);
bool solune_hardware_session(const SoluneSession *, SoluneHardwareSpec *);
const char *solune_hardware_new(uint8_t, bool, bool, SoluneHardwareSpec *);
const char *solune_backup(SoluneSession *, const char *);
const char *solune_recovery_copy(SoluneSession *, const char *, SoluneBytes, const char *, SoluneCost);
const char *solune_keyfile(const char *);
size_t solune_count(const SoluneSession *);
bool solune_at(const SoluneSession *, size_t, SoluneEntry *);
bool solune_get(const SoluneSession *, uint64_t, SoluneEntry *);
const char *solune_put(SoluneSession *, const SoluneEntry *, uint64_t *);
const char *solune_import(SoluneSession *, const SoluneEntry *, size_t);
const char *solune_import_kdbx(SoluneSession *, const SoluneEntry *, size_t, SoluneBytes, SoluneBytes,
                              SoluneBytes, const SoluneImportDetails *);
size_t solune_attachment_count(const SoluneSession *);
bool solune_attachment_at(const SoluneSession *, uint64_t, size_t, SoluneBytes *, size_t *);
bool solune_attachment_data(const SoluneSession *, size_t, uint64_t *, SoluneBytes *, SoluneBytes *);
size_t solune_history_count(const SoluneSession *);
bool solune_history_owner(const SoluneSession *, size_t, uint64_t *);
bool solune_history_at(const SoluneSession *, uint64_t, size_t, SoluneEntry *, bool);
const char *solune_history_restore(SoluneSession *, uint64_t, size_t);
void solune_history_clear(SoluneSession *, uint64_t);
size_t solune_custom_count(const SoluneSession *);
bool solune_custom_at(const SoluneSession *, size_t, uint64_t *, SoluneBytes *, SoluneBytes *,
                      bool *, bool);
const char *solune_custom_set(SoluneSession *, uint64_t, size_t, SoluneBytes, SoluneBytes, bool);
const char *solune_custom_remove(SoluneSession *, uint64_t, size_t);
const char *solune_attach(SoluneSession *, uint64_t, SoluneBytes, const char *);
const char *solune_detach(SoluneSession *, uint64_t, size_t);
const char *solune_extract(const SoluneSession *, uint64_t, size_t, const char *);
const char *solune_exchange_read(const char *, SoluneBytes *);
void solune_exchange_free(SoluneBytes);
const char *solune_exchange_write(const char *, SoluneBytes);
void solune_touch(SoluneSession *, uint64_t);
const char *solune_status(SoluneSession *, uint64_t, uint8_t);
const char *solune_purge(SoluneSession *, uint64_t);
const char *solune_generate(unsigned char *, size_t, SoluneBytes, SoluneBytes);
const char *solune_generate_encoded(unsigned char *, size_t, uint8_t, size_t, const char *, size_t *);
const char *solune_pad(SoluneSession *, uint64_t, size_t);
const char *solune_otp(const SoluneSession *, uint64_t, unsigned char output[8], uint8_t *, uint64_t *);
const char *solune_advance_hotp(SoluneSession *, uint64_t, uint64_t);
void solune_wipe(unsigned char *, size_t);
bool solune_signing_available(uint8_t);
const char *solune_signing_create(SoluneSession *, uint8_t, SoluneBytes, SoluneBytes, uint64_t *);
const char *solune_signing_import(SoluneSession *, SoluneBytes, SoluneBytes, SoluneBytes, uint64_t *);
const char *solune_signing_run(SoluneSession *, uint64_t, uint8_t, SoluneBytes, SoluneBytes,
                              uint32_t, SoluneBytes *, bool *);

#ifdef __cplusplus
}
#endif

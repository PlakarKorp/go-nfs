/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * The pNFS block volume layout, RFC 5663 2, and the pNFS SCSI layout,
 * RFC 8154 2. The layout type LAYOUT4_SCSI is spliced into nfs7863.x.
 * RFC 8154 misses the comma after PNFS_SCSI_VOLUME_STRIPE and has one after
 * PNFS_SCSI_VOLUME_BASE: moved here.
 */
struct pnfs_block_sig_component4 { /* disk signature component */
    int64_t bsc_sig_offset;        /* byte offset of component
                                      on volume*/
    opaque  bsc_contents<>;        /* contents of this component
                                      of the signature */
};

enum pnfs_block_volume_type4 {
    PNFS_BLOCK_VOLUME_SIMPLE = 0,  /* volume maps to a single
                                      LU */
    PNFS_BLOCK_VOLUME_SLICE  = 1,  /* volume is a slice of
                                      another volume */
    PNFS_BLOCK_VOLUME_CONCAT = 2,  /* volume is a
                                      concatenation of
                                      multiple volumes */
    PNFS_BLOCK_VOLUME_STRIPE = 3   /* volume is striped across
                                      multiple volumes */
};

const PNFS_BLOCK_MAX_SIG_COMP = 16;/* maximum components per
                                      signature */
struct pnfs_block_simple_volume_info4 {
    pnfs_block_sig_component4 bsv_ds<PNFS_BLOCK_MAX_SIG_COMP>;
                                   /* disk signature */
};


struct pnfs_block_slice_volume_info4 {
    offset4  bsv_start;            /* offset of the start of the
                                      slice in bytes */
    length4  bsv_length;           /* length of slice in bytes */
    uint32_t bsv_volume;           /* array index of sliced
                                      volume */
};

struct pnfs_block_concat_volume_info4 {
    uint32_t  bcv_volumes<>;       /* array indices of volumes
                                      which are concatenated */
};

struct pnfs_block_stripe_volume_info4 {
    length4  bsv_stripe_unit;      /* size of stripe in bytes */
    uint32_t bsv_volumes<>;        /* array indices of volumes
                                      which are striped across --
                                      MUST be same size */
};

union pnfs_block_volume4 switch (pnfs_block_volume_type4 type) {
    case PNFS_BLOCK_VOLUME_SIMPLE:
        pnfs_block_simple_volume_info4 bv_simple_info;
    case PNFS_BLOCK_VOLUME_SLICE:
        pnfs_block_slice_volume_info4 bv_slice_info;
    case PNFS_BLOCK_VOLUME_CONCAT:
        pnfs_block_concat_volume_info4 bv_concat_info;
    case PNFS_BLOCK_VOLUME_STRIPE:
        pnfs_block_stripe_volume_info4 bv_stripe_info;
};

/* block layout specific type for da_addr_body */
struct pnfs_block_deviceaddr4 {
    pnfs_block_volume4 bda_volumes<>; /* array of volumes */
};

enum pnfs_block_extent_state4 {
    PNFS_BLOCK_READ_WRITE_DATA = 0,/* the data located by this
                                      extent is valid
                                      for reading and writing. */
    PNFS_BLOCK_READ_DATA      = 1, /* the data located by this
                                      extent is valid for reading
                                      only; it may not be
                                      written. */
    PNFS_BLOCK_INVALID_DATA   = 2, /* the location is valid; the
                                      data is invalid.  It is a
                                      newly (pre-) allocated
                                      extent.  There is physical
                                      space on the volume. */
    PNFS_BLOCK_NONE_DATA      = 3  /* the location is invalid.
                                      It is a hole in the file.
                                      There is no physical space
                                      on the volume. */
};

struct pnfs_block_extent4 {
    deviceid4    bex_vol_id;       /* id of logical volume on
                                      which extent of file is
                                      stored. */
    offset4      bex_file_offset;  /* the starting byte offset in
                                      the file */
    length4      bex_length;       /* the size in bytes of the
                                      extent */
    offset4      bex_storage_offset;  /* the starting byte offset
                                      in the volume */
    pnfs_block_extent_state4 bex_state;
                                   /* the state of this extent */
};

/* block layout specific type for loc_body */
struct pnfs_block_layout4 {
    pnfs_block_extent4 blo_extents<>;
                                   /* extents which make up this
                                      layout. */
};

/* block layout specific type for lou_body */
struct pnfs_block_layoutupdate4 {
    pnfs_block_extent4 blu_commit_list<>;
                                   /* list of extents which
                                    * now contain valid data.
                                    */
};

/* block layout specific type for loh_body */
struct pnfs_block_layouthint4 {
    uint64_t blh_maximum_io_time;  /* maximum i/o time in seconds
                                      */
};

enum pnfs_scsi_volume_type4 {
    PNFS_SCSI_VOLUME_SLICE  = 1,  /* volume is a slice of
                                     another volume */
    PNFS_SCSI_VOLUME_CONCAT = 2,  /* volume is a
                                     concatenation of
                                     multiple volumes */
    PNFS_SCSI_VOLUME_STRIPE = 3,  /* volume is striped across
                                     multiple volumes */
    PNFS_SCSI_VOLUME_BASE   = 4   /* volume maps to a single
                                     LU */
};

/*
 * Code sets from SPC-4.
 */
enum pnfs_scsi_code_set {
    PS_CODE_SET_BINARY     = 1,
    PS_CODE_SET_ASCII      = 2,
    PS_CODE_SET_UTF8       = 3
};

/*
 * Designator types taken from SPC-4.
 *
 * Other values are allocated in SPC-4 but are not mandatory to
 * implement or aren't logical unit names.
 */
enum pnfs_scsi_designator_type {
    PS_DESIGNATOR_T10      = 1,
    PS_DESIGNATOR_EUI64    = 2,
    PS_DESIGNATOR_NAA      = 3,
    PS_DESIGNATOR_NAME     = 8
};

/*
 * Logical unit name + reservation key.
 */
struct pnfs_scsi_base_volume_info4 {
    pnfs_scsi_code_set             sbv_code_set;
    pnfs_scsi_designator_type      sbv_designator_type;
    opaque                         sbv_designator<>;
    uint64_t                       sbv_pr_key;
};

struct pnfs_scsi_slice_volume_info4 {
    offset4  ssv_start;            /* offset of the start of
                                      the slice in bytes */
    length4  ssv_length;           /* length of slice in
                                      bytes */
    uint32_t ssv_volume;           /* array index of sliced
                                      volume */
};

struct pnfs_scsi_concat_volume_info4 {
    uint32_t  scv_volumes<>;       /* array indices of volumes
                                      that are concatenated */
};

struct pnfs_scsi_stripe_volume_info4 {
    length4  ssv_stripe_unit;      /* size of stripe in bytes */
    uint32_t ssv_volumes<>;        /* array indices of
                                      volumes that are striped
                                      across -- MUST be same
                                      size */
};

union pnfs_scsi_volume4 switch (pnfs_scsi_volume_type4 type) {
    case PNFS_SCSI_VOLUME_BASE:
        pnfs_scsi_base_volume_info4 sv_simple_info;
    case PNFS_SCSI_VOLUME_SLICE:
        pnfs_scsi_slice_volume_info4 sv_slice_info;
    case PNFS_SCSI_VOLUME_CONCAT:
        pnfs_scsi_concat_volume_info4 sv_concat_info;
    case PNFS_SCSI_VOLUME_STRIPE:
        pnfs_scsi_stripe_volume_info4 sv_stripe_info;
};

/* SCSI layout-specific type for da_addr_body */
struct pnfs_scsi_deviceaddr4 {
    pnfs_scsi_volume4 sda_volumes<>; /* array of volumes */
};

enum pnfs_scsi_extent_state4 {
    PNFS_SCSI_READ_WRITE_DATA = 0, /* the data located by
                                      this extent is valid
                                      for reading and
                                      writing. */
    PNFS_SCSI_READ_DATA      = 1,  /* the data located by this
                                      extent is valid for
                                      reading only; it may not
                                      be written. */
    PNFS_SCSI_INVALID_DATA   = 2,  /* the location is valid; the
                                      data is invalid.  It is a
                                      newly (pre-)allocated
                                      extent.  The client MUST
                                      not read from this
                                      space. */
    PNFS_SCSI_NONE_DATA      = 3   /* the location is invalid.
                                      It is a hole in the file.
                                      The client MUST NOT read
                                      from or write to this
                                      space. */
};

struct pnfs_scsi_extent4 {
    deviceid4    se_vol_id;         /* id of the volume on
                                       which extent of file is
                                       stored */
    offset4      se_file_offset;    /* starting byte offset
                                       in the file */
    length4      se_length;         /* size in bytes of the
                                       extent */
    offset4      se_storage_offset; /* starting byte offset
                                       in the volume */
    pnfs_scsi_extent_state4 se_state;
                                    /* state of this extent */
};

/* SCSI layout-specific type for loc_body */
struct pnfs_scsi_layout4 {
    pnfs_scsi_extent4 sl_extents<>;
                                   /* extents that make up this
                                      layout */
};

/* SCSI layout-specific type for lou_body */

struct pnfs_scsi_range4 {
    offset4      sr_file_offset;   /* starting byte offset
                                      in the file */
    length4      sr_length;        /* size in bytes */
};

struct pnfs_scsi_layoutupdate4 {
    pnfs_scsi_range4 slu_commit_list<>;
                                   /* list of extents that
                                    * now contain valid data.
                                    */
};

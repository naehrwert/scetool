/*
* Copyright (c) 2011-2013 by naehrwert
* This file is released under the GPLv2.
*/

#include "types.h"
#include "config.h"
#include "util.h"
#include "sce.h"
#include "elf.h"
#include "self.h"
#include "keys.h"

/*! SELF types. */
id_to_name_t _program_types[] = 
{
	{PROGRAM_TYPE_LV0, "lv0"},
	{PROGRAM_TYPE_LV1, "lv1"},
	{PROGRAM_TYPE_LV2, "lv2"},
	{PROGRAM_TYPE_APP, "Application"},
	{PROGRAM_TYPE_ISO, "Isolated SPU Module"},
	{PROGRAM_TYPE_LDR, "Secure Loader"},
	{PROGRAM_TYPE_UNK_7, "Unknown 7"},
	{PROGRAM_TYPE_NPDRM, "NPDRM Application"},
	{0, NULL}
};

/*! SELF types as parameter. */
id_to_name_t _program_types_params[] = 
{
	{PROGRAM_TYPE_LV0, "LV0"},
	{PROGRAM_TYPE_LV1, "LV1"},
	{PROGRAM_TYPE_LV2, "LV2"},
	{PROGRAM_TYPE_APP, "APP"},
	{PROGRAM_TYPE_ISO, "ISO"},
	{PROGRAM_TYPE_LDR, "LDR"},
	//{PROGRAM_TYPE_UNK_7, "UNK7"},
	{PROGRAM_TYPE_NPDRM, "NPDRM"},
	{0, NULL}
};

/* Supplemental header types. */
id_to_name_t _supplemental_header_types[] = 
{
	{SPPL_HEADER_TYPE_SELF_CONTROL_FLAGS, "SELF Control Flags"},
	{SPPL_HEADER_TYPE_ELF_DIGEST_HEADER, "ELF Digest Header"},
	{SPPL_HEADER_TYPE_NPDRM_HEADER, "NPDRM Header"},
	{0, NULL}
};

/*! Optional header types. */
id_to_name_t _optional_header_types[] = 
{
	{OPT_HEADER_TYPE_CAP_FLAGS, "Capability Flags"},
	{OPT_HEADER_TYPE_INDIV_SEED, "Individual Seed"},
	{OPT_HEADER_TYPE_CONTROL_FLAGS, "Control Flags"},
	{0, NULL}
};

/*! NP DRM types. */
id_to_name_t _np_drm_types[] = 
{
	{NP_DRM_TYPE_NETWORK, "NETWORK"},
	{NP_DRM_TYPE_LOCAL, "LOCAL"},
	{NP_DRM_TYPE_FREE, "FREE"},
	{0, NULL}
};

/*! NPDRM application types. */
id_to_name_t _np_app_types[] = 
{
	{NP_TYPE_SPRX, "SPRX"},
	{NP_TYPE_EXEC, "EXEC"},
	{NP_TYPE_USPRX, "USPRX"},
	{NP_TYPE_UEXEC, "UEXEC"},
	{0, NULL}
};

/*! Auth IDs. */
id_to_name_t _auth_ids[] = 
{
	{0x0000000100000001, "updater_frontend (lv1)"},
	{0x0000000100000002, "sc_iso"},
	{0x0000000100000005, "spu_pkg_rvk_verifier"},
	{0x0000000100006000, "update_manager_server (lv1)"},
	{0x0000000100009000, "sc_manager_server (lv1)"},
	{0x0000000100011000, "spm_server (lv1)"},
	{0x0000000100014000, "lv2_loader (lv1)"},
	{0x0000000100015000, "profile_loader (lv1)"},
	{0x0000000100016000, "pme_init (lv1)"},
	{0x0000000100017000, "individual_info_mgr_server (lv1)"},
	{0x0000000100018000, "dispatcher (lv1)"},
	{0x1010000001000003, "retail game/update"},
	{0x1020000401000001, "ps2emu"},
	{0x1050000003000001, "lv2_kernel"},
	{0x1070000001000002, "onicore_child"},
	{0x1070000002000002, "mcore"},
	{0x1070000003000002, "mgvideo"},
	{0x1070000004000002, "swagner, swreset"},
	{0x107000000E000001, "vtrm_server (lv1)"},
	{0x107000000F000001, "update_manager_server (lv1)"},
	{0x1070000010000001, "sc_manager_server (lv1)"},
	{0x1070000011000001, "secure_rtc_server (lv1)"},
	{0x1070000012000001, "spm_server (lv1)"},
	{0x1070000013000001, "sb_manager_server (lv1)"},
	{0x1070000014000001, "framework (lv1)"},
	{0x1070000015000001, "lv2_loader (lv1)"},
	{0x1070000016000001, "profile_loader (lv1)"},
	{0x1070000017000001, "ss_init (lv1)"},
	{0x1070000018000001, "individual_info_mgr_server (lv1)"},
	{0x1070000019000001, "app_info_manager_server (lv1)"},
	{0x107000001A000001, "ss_sc_init_pu (lv1)"},
	{0x107000001C000001, "updater_frontend (lv1)"},
	{0x107000001D000001, "sysmgr_ss (lv1)"},
	{0x107000001F000001, "sb_iso_spu_module"},
	{0x1070000020000001, "sc_iso, sc_iso_factory"},
	{0x1070000021000001, "spp_verifier"},
	{0x1070000022000001, "spu_pkg_rvk_verifier"},
	{0x1070000023000001, "spu_token_processor"},
	{0x1070000024000001, "sv_iso_spu_module"},
	{0x1070000025000001, "aim_spu_module"},
	{0x1070000026000001, "ss_sc_init"},
	{0x1070000027000001, "dispatcher (lv1)"},
	{0x1070000028000001, "factory_data_mngr_server (lv1)"},
	{0x1070000029000001, "fdm_spu_module"},
	{0x1070000032000001, "ss_server1 (lv1)"},
	{0x1070000033000001, "ss_server2 (lv1)"},
	{0x1070000034000001, "ss_server3 (lv1)"},
	{0x1070000037000001, "mc_iso_spu_module"},
	{0x1070000039000001, "bdp_bdmv"},
	{0x107000003A000001, "bdj"},
	{0x1070000040000001, "sys/external modules"},
	{0x1070000041000001, "ps1emu"},
	{0x1070000043000001, "me_iso_spu_module"},
	{0x1070000046000001, "spu_mode_auth"},
	{0x1070000047000001, "otheros"},
	{0x1070000048000001, "ftpd"},
	{0x107000004C000001, "spu_utoken_processor"},
	{0x1070000052000001, "sys/internal + vsh/module modules"},
	{0x1070000055000001, "manu_info_spu_module"},
	{0x1070000058000001, "me_iso_for_ps2emu"},
	{0x1070000059000001, "sv_iso_for_ps2emu"},
	{0x1070000300000001, "Lv2diag BD Remarry"},
	{0x10700003FC000001, "emer_init"},
	{0x10700003FD000001, "ps3swu"},
	{0x10700003FF000001, "Lv2diag FW Stuff"},
	{0x1070000409000001, "pspemu"},
	{0x107000040A000001, "psp_translator"},
	{0x107000040B000001, "pspemu modules"},
	{0x107000040C000001, "pspemu drm"},
	{0x1070000500000001, "cellftp"},
	{0x1070000501000001, "hdd_copy"},
	{0x10700005FC000001, "sys_audio"},
	{0x10700005FD000001, "sys_init_osd"},
	{0x10700005FF000001, "vsh"},
	{0x1FF0000001000001, "lv0"},
	{0x1FF0000002000001, "lv1"},
	{0x1FF0000008000001, "lv1ldr"},
	{0x1FF0000009000001, "lv2ldr"},
	{0x1FF000000A000001, "isoldr"},
	{0x1FF000000B000001, "rvkldr"},
	{0x1FF000000C000001, "appldr"},
	{0, NULL}
};

/*! Vender IDs. */
id_to_name_t _vender_ids[] = 
{
	{0xFF000000, "hv"},
	{0x07000001, "system"},
	{0x01000002, "normal"},
	{0x05000002, "lv2"},
	{0x02000003, "ps2emu"},
	{0, NULL}
};

/*! ELF machines. */
id_to_name_t _e_machines[] = 
{
	{EM_PPC, "PowerPC"},
	{EM_PPC64, "PowerPC64"},
	{EM_SPU, "PS3 SPU"},
	{0, NULL}
};

/*! ELF types. */
id_to_name_t _e_types[] = 
{
	{ET_EXEC, "EXEC"},
	{ET_SCE_PPURELEXEC, "SCE_PPURELEXEC"},
	{0, NULL}
};

/*! Section header types. */
id_to_name_t _sh_types[] = 
{
	{SHT_NULL, "NULL"},
	{SHT_PROGBITS, "PROGBITS"},
	{SHT_SYMTAB, "SYMTAB"},
	{SHT_STRTAB, "STRTAB"},
	{SHT_RELA, "RELA"},
	{SHT_HASH, "HASH"},
	{SHT_DYNAMIC, "DYNAMIC"},
	{SHT_NOTE, "NOTE"},
	{SHT_NOBITS, "NOBITS"},
	{SHT_REL, "REL"},
	{SHT_SHLIB, "SHLIB"},
	{SHT_DYNSYM, "DYNSYM"},
	{SHT_INIT_ARRAY, "INIT_ARRAY"},
	{SHT_FINI_ARRAY, "FINI_ARRAY"},
	{SHT_PREINIT_ARRAY, "PREINIT_ARRAY"},
	{SHT_GROUP, "GROUP"},
	{SHT_SYMTAB_SHNDX, "SYMTAB_SHNDX"},
	{0, NULL}
};

/*! Program header types. */
id_to_name_t _ph_types[] = 
{
	{PT_NULL, "NULL"},
	{PT_LOAD, "LOAD"},
	{PT_DYNAMIC, "DYNAMIC"},
	{PT_INTERP, "INTERP"},
	{PT_NOTE, "NOTE"},
	{PT_SHLIB, "SHLIB"},
	{PT_PHDR, "PHDR"},
	{PT_TLS, "TLS"},
	{PT_NUM, "NUM"},
	{PT_PROC_PARAM, "PARAM"},
	{PT_PROC_PRX_PARAM, "PRXPARAM"},
	{PT_SCE_PPURELA, "PPURELA"},
	{PT_SCE_SEGSYM, "SEGSYM"},
	{0, NULL}
};

/*! Certified file segment types (SELF). */
id_to_name_t _certified_file_segment_types[] =
{
	{METADATA_SECTION_TYPE_SHDR, "SHDR"},
	{METADATA_SECTION_TYPE_PHDR, "PHDR"},
	{METADATA_SECTION_TYPE_SCEV, "SCEV"},
	{0, NULL}
};

/*! Certified file segment types (RVK). */
id_to_name_t _certified_file_segment_types_rvk[] =
{
	{SEGMENT_TYPE_REVOKE_LIST_HEADER, "RVKHDR"},
	{SEGMENT_TYPE_REVOKE_LIST_TABLE, "RVKTBL"},
	{0, NULL}
};

/*! Certified file segment types (PKG). */
id_to_name_t _certified_file_segment_types_pkg[] =
{
	{SEGMENT_TYPE_UPDATE_PACKAGE_HEADER, "PKGHDR"},
	{SEGMENT_TYPE_UPDATE_PACKAGE_CONTENTS_HEADER, "PKGCONTHDR"},
	{SEGMENT_TYPE_UPDATE_PACKAGE, "PKGCONTENT"},
	{0, NULL}
};

/*! Certified file segment types (SPP). */
id_to_name_t _certified_file_segment_types_spp[] =
{
	{SEGMENT_TYPE_SECURITY_POLICY_PROFILE_HEADER, "SPPHDR"},
	{SEGMENT_TYPE_SECURITY_POLICY_PROFILE_SEGMENT, "SPPSEG"},
	{0, NULL}
};



/*! Key types. */
id_to_name_t _key_categories[] = 
{
	{KEYCATEGORY_SELF, "SELF"},
	{KEYCATEGORY_RVK, "RVK"},
	{KEYCATEGORY_PKG, "PKG"},
	{KEYCATEGORY_SPP, "SPP"},
	{KEYCATEGORY_OTHER, "OTHER"},
	{0, NULL}
};

/*! Cert file types. */
id_to_name_t _cert_file_categories[] = 
{
	{CF_CATEGORY_SELF, "SELF"},
	{CF_CATEGORY_RVK, "RVK"},
	{CF_CATEGORY_PKG, "PKG"},
	{CF_CATEGORY_SPP, "SPP"},
	{0, NULL}
};

id_to_name_t _enc_algorithms[] = 
{
	{ENC_ALGORITHM_PLAIN, "PLAIN"},
	{ENC_ALGORITHM_AES128_CBC, "AES128-CBC"},
	{ENC_ALGORITHM_AES128_CTR, "AES128-CTR"},
	{ENC_ALGORITHM_AES256_CBC, "AES256_CBC"},
	{0, NULL}
};

id_to_name_t _comp_algorithms[] = 
{
	{COMP_ALGORITHM_PLAIN, "PLAIN"},
	{COMP_ALGORITHM_ZLIB, "ZLIB"},
	{0, NULL}
};

id_to_name_t _sign_algorithms[] = 
{
	{SIGN_ALGORITHM_ECDSA, "ECDSA"},
	{SIGN_ALGORITHM_SHA1_HMAC, "SHA1_HMAC"},
	{SIGN_ALGORITHM_SHA1, "SHA1"},
	{0, NULL}
};

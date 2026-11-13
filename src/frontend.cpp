/*
* Copyright (c) 2011-2013 by naehrwert
* This file is released under the GPLv2.
*/
#define _CRT_SECURE_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "types.h"
#include "config.h"
#include "aes.h"
#include "util.h"
#include "keys.h"
#include "sce.h"
#include "sce_inlines.h"
#include "self.h"
#include "np.h"
#include "rvk.h"
#include "spp.h"
#include "pkg.h"
#include "util.h"
#include "tables.h"

/*! Parameters. */
extern s8 *_template;
extern s8 *_category;
extern s8 *_compress_data;
extern s8 *_skip_sections;
extern s8 *_key_rev;
extern s8 *_meta_info;
extern s8 *_keyset;
extern s8 *_auth_id;
extern s8 *_vender_id;
extern s8 *_program_type;
extern s8 *_app_version;
extern s8 *_fw_version;
extern s8 *_add_shdrs;
extern s8 *_ctrl_flags;
extern s8 *_cap_flags;
extern s8 *_indiv_seed;
extern s8 *_drm_type;
extern s8 *_app_type;
extern s8 *_content_id;
extern s8 *_real_fname;
extern s8 *_add_sig;
extern s8 *_pkg_type;
extern s8 *_pkg_id;
extern s8 *_pkg_version;
extern s8 *_pkg_attribute;
extern s8 *_pkg_region;
extern s8 *_pkg_image_offset;
extern s8 *_pkg_chunk_offset;
extern s8 *_pkg_current_chunk;
extern s8 *_pkg_chunks_total;

static bool _is_hexdigit(s8 c)
{
	if((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
		return TRUE;
	return FALSE;
}

static bool _is_hexnumber(const s8 *str)
{
	u32 i, len = strlen(str);
	for(i = 0; i < len; i++)
		if(_is_hexdigit(str[i]) == FALSE)
			return FALSE;
	return TRUE;
}

static bool _fill_self_config_template(s8 *file, self_config_t *sconf)
{
	u8 *buf = _read_buffer(file, NULL);
	if(buf != NULL)
	{
		sce_buffer_ctxt_t *ctxt = sce_create_ctxt_from_buffer(buf);
		if(ctxt != NULL)
		{
			if(sce_decrypt_header(ctxt, NULL, NULL))
			{
				_LOG_VERBOSE("Template header decrypted.\n");

				_LOG_VERBOSE("Using:\n");
				sconf->key_revision = _ES16(ctxt->cfh->attribute);
				_IF_VERBOSE(printf(" Key Revision 0x%04X\n", sconf->key_revision));
				sconf->auth_id = _ES64(ctxt->self.ai->auth_id);
				_IF_VERBOSE(printf(" Auth-ID      0x%016llX\n", sconf->auth_id));
				sconf->vender_id = _ES32(ctxt->self.ai->vender_id);
				_IF_VERBOSE(printf(" Vender-ID    0x%08X\n", sconf->vender_id));
				sconf->program_type = _ES32(ctxt->self.ai->program_type);
				_IF_VERBOSE(printf(" Program-Type 0x%08X\n", sconf->program_type));
				sconf->app_version = _ES64(ctxt->self.ai->version);
				_IF_VERBOSE(printf(" APP-Version  0x%016llX\n", sconf->app_version));

				supplemental_header_t *ci = sce_get_supplemental_header(ctxt, SPPL_HEADER_TYPE_ELF_DIGEST_HEADER);
				ci_data_digest_40_t *cid = (ci_data_digest_40_t *)((u8 *)ci + sizeof(supplemental_header_t));
				_es_ci_data_digest_40(cid);
				sconf->fw_version = sce_decver_to_hexver(cid->fw_version);
				_IF_VERBOSE(printf(" FW Version   0x%016llX\n", sconf->fw_version));

				ci = sce_get_supplemental_header(ctxt, SPPL_HEADER_TYPE_SELF_CONTROL_FLAGS);
				sconf->ctrl_flags = (u8 *)_memdup(((u8 *)ci) + sizeof(supplemental_header_t), 0x20);
				_IF_VERBOSE(_hexdump(stdout, " Control Flags   ", 0, sconf->ctrl_flags, 0x20, 0));


				opt_header_t *oh = sce_get_opt_header(ctxt, OPT_HEADER_TYPE_CAP_FLAGS);
				sconf->cap_flags = (u8 *)_memdup(((u8 *)oh) + sizeof(opt_header_t), 0x20);
				_IF_VERBOSE(_hexdump(stdout, " Capability Flags", 0, sconf->cap_flags, 0x20, 0));

				sconf->indiv_seed = NULL;
				if(_ES32(ctxt->self.ai->program_type) == PROGRAM_TYPE_ISO)
				{
					oh = sce_get_opt_header(ctxt, OPT_HEADER_TYPE_INDIV_SEED);
					sconf->indiv_seed = (u8 *)_memdup(((u8 *)oh) + sizeof(opt_header_t), _ES32(oh->size) - sizeof(opt_header_t));
					sconf->indiv_seed_size = _ES32(oh->size) - sizeof(opt_header_t);
					_IF_VERBOSE(_hexdump(stdout, " Individual Seed", 0, sconf->indiv_seed, sconf->indiv_seed_size, 0));
				}

				sconf->add_shdrs = TRUE;
				if(_add_shdrs != NULL)
					if(strcmp(_add_shdrs, "FALSE") == 0)
						sconf->add_shdrs = FALSE;

				sconf->skip_sections = TRUE;
				if(_skip_sections != NULL)
					if(strcmp(_skip_sections, "FALSE") == 0)
						sconf->skip_sections = FALSE;

				sconf->npdrm_config = NULL;

				return TRUE;
			}
			else
				printf("[*] Warning: Could not decrypt template header.\n");
			free(ctxt);
		}
		else
			printf("[*] Error: Could not process template %s\n", file);
		free(buf);
	}
	else
		printf("[*] Error: Could not load template %s\n", file);

	return FALSE;
}

static bool _fill_self_config(self_config_t *sconf)
{
	if(_key_rev == NULL)
	{
		printf("[*] Error: Please specify a key revision.\n");
		return FALSE;
	}
	if(_is_hexnumber(_key_rev) == FALSE)
	{
		printf("[*] Error (Key Revision): Please provide a valid hexadecimal number.\n");
		return FALSE;
	}
	sconf->key_revision = (u16)_x_to_u64(_key_rev);

	if(_auth_id == NULL)
	{
		printf("[*] Error: Please specify an auth ID.\n");
		return FALSE;
	}
	sconf->auth_id = _x_to_u64(_auth_id);

	if(_vender_id == NULL)
	{
		printf("[*] Error: Please specify a vender ID.\n");
		return FALSE;
	}
	sconf->vender_id = (u32)_x_to_u64(_vender_id);

	if(_program_type == NULL)
	{
		printf("[*] Error: Please specify a program type.\n");
		return FALSE;
	}
	u64 type = _get_id(_program_types_params, _program_type);
	if(type == (u64)(-1))
	{
		printf("[*] Error: Invalid program type.\n");
		return FALSE;
	}
	sconf->program_type = (u32)type;

	if(_app_version == NULL)
	{
		printf("[*] Error: Please specify an application version.\n");
		return FALSE;
	}
	sconf->app_version = _x_to_u64(_app_version);

	sconf->fw_version = 0;
	if(_fw_version != NULL)
		sconf->fw_version = _x_to_u64(_fw_version);

	sconf->add_shdrs = TRUE;
	if(_add_shdrs != NULL)
		if(strcmp(_add_shdrs, "FALSE") == 0)
			sconf->add_shdrs = FALSE;

	sconf->skip_sections = TRUE;
	if(_skip_sections != NULL)
		if(strcmp(_skip_sections, "FALSE") == 0)
			sconf->skip_sections = FALSE;

	sconf->ctrl_flags = NULL;
	if(_ctrl_flags != NULL)
	{
		if(strlen(_ctrl_flags) != 0x20*2)
		{
			printf("[*] Error: Control flags need to be 32 bytes.\n");
			return FALSE;
		}
		sconf->ctrl_flags = _x_to_u8_buffer(_ctrl_flags);
	}

	sconf->cap_flags = NULL;
	if(_cap_flags != NULL)
	{
		if(strlen(_cap_flags) != 0x20*2)
		{
			printf("[*] Error: Capability flags need to be 32 bytes.\n");
			return FALSE;
		}
		sconf->cap_flags = _x_to_u8_buffer(_cap_flags);
	}

	sconf->indiv_seed = NULL;
	if(_indiv_seed != NULL)
	{
		u32 len = strlen(_indiv_seed);
		if(len > 0x100*2)
		{
			printf("[*] Error: Individual seed must be <= 0x100 bytes.\n");
			return FALSE;
		}
		sconf->indiv_seed = _x_to_u8_buffer(_indiv_seed);
		sconf->indiv_seed_size = len / 2;
	}

	sconf->npdrm_config = NULL;

	return TRUE;
}

static bool _fill_npdrm_config(self_config_t *sconf)
{
	if((sconf->npdrm_config = (npdrm_config_t *)malloc(sizeof(npdrm_config_t))) == NULL)
		return FALSE;

	if(_drm_type == NULL)
	{
		printf("[*] Error: Please specify a drm type.\n");
		return FALSE;
	}
	//TODO!
	if(strcmp(_drm_type, "FREE") == 0)
		sconf->npdrm_config->drm_type = NP_DRM_TYPE_FREE;
	else if(strcmp(_drm_type, "LOCAL") == 0)
		sconf->npdrm_config->drm_type = NP_DRM_TYPE_LOCAL;
	else
	{
		printf("[*] Error: Only supporting LOCAL and FREE drm types for now.\n");
		return FALSE;
	}

	if(_app_type == NULL)
	{
		printf("[*] Error: Please specify an application type.\n");
		return FALSE;
	}
	u64 type = _get_id(_np_app_types, _app_type);
	if(type == (u64)(-1))
	{
		printf("[*] Error: Invalid application type.\n");
		return FALSE;
	}
	sconf->npdrm_config->app_type = (u32)type;

	if(_content_id == NULL)
	{
		printf("[*] Error: Please specify a content ID.\n");
		return FALSE;
	}
	strncpy((s8 *)sconf->npdrm_config->content_id, _content_id, 0x30);

	if(_real_fname == NULL)
	{
		printf("[*] Error: Please specify a real filename.\n");
		return FALSE;
	}
	sconf->npdrm_config->real_fname = _real_fname;

	return TRUE;
}

/*! Parse a required hexadecimal option. */
static bool _get_hex_arg(const s8 *arg, const s8 *name, u64 *out)
{
	if(arg == NULL)
	{
		printf("[*] Error: Please specify %s.\n", name);
		return FALSE;
	}
	if(_is_hexnumber(arg) == FALSE)
	{
		printf("[*] Error (%s): Please provide a valid hexadecimal number.\n", name);
		return FALSE;
	}
	*out = _x_to_u64(arg);
	return TRUE;
}

/*! Parse an optional hexadecimal option, falling back to a default value. */
static bool _get_hex_arg_opt(const s8 *arg, const s8 *name, u64 def, u64 *out)
{
	if(arg == NULL)
	{
		*out = def;
		return TRUE;
	}
	return _get_hex_arg(arg, name, out);
}

/*! Fill PKG config values from a template PKG. */
static bool _fill_pkg_config_template(s8 *file, pkg_config_t *pconf)
{
	bool res = FALSE;
	u8 *buf = _read_buffer(file, NULL);

	if(buf == NULL)
	{
		printf("[*] Error: Could not load template %s\n", file);
		return FALSE;
	}

	sce_buffer_ctxt_t *ctxt = sce_create_ctxt_from_buffer(buf);
	if(ctxt == NULL)
		printf("[*] Error: Could not process template %s\n", file);
	else if(_ES16(ctxt->cfh->category) != CF_CATEGORY_PKG)
		printf("[*] Error: Template %s is not a PKG.\n", file);
	else if(sce_decrypt_header(ctxt, NULL, NULL) == FALSE)
		printf("[*] Error: Could not decrypt template header.\n");
	else
	{
		update_package_header_t *pkgh = (update_package_header_t *)pkg_find_segment(ctxt, SEGMENT_TYPE_UPDATE_PACKAGE_HEADER);
		update_package_contents_header_t *pkgch = (update_package_contents_header_t *)pkg_find_segment(ctxt, SEGMENT_TYPE_UPDATE_PACKAGE_CONTENTS_HEADER);

		if(pkgh == NULL || pkgch == NULL)
			printf("[*] Error: Template has no update package headers.\n");
		else
		{
			_LOG_VERBOSE("Template header decrypted.\n");

			pconf->type = _ES32(pkgh->type);
			pconf->id = _ES64(pkgh->id);
			pconf->data_version = _ES64(pkgh->data_version);
			pconf->attribute = _ES32(pkgh->attribute);
			pconf->region = _ES32(pkgh->region);
			pconf->image_offset = _ES64(pkgh->image_offset);
			pconf->chunk_offset = _ES64(pkgch->chunk_offset);
			pconf->current_chunk = _ES64(pkgch->current_chunk);
			pconf->chunks_total = _ES64(pkgch->chunks_total);

			res = TRUE;
		}
	}

	if(ctxt != NULL)
		free(ctxt);
	free(buf);

	return res;
}

/*! Warn about an option that is taken from the template instead. */
static void _warn_template_arg(const s8 *arg, const s8 *name)
{
	if(arg != NULL)
		printf("[*] Warning: --%s ignored, taken from template.\n", name);
}

static bool _fill_pkg_config(pkg_config_t *pconf)
{
	u64 v;

	memset(pconf, 0, sizeof(pkg_config_t));

	//PKGs always use key revision 0.
	pconf->key_revision = 0;

	if(_template != NULL)
	{
		if(_fill_pkg_config_template(_template, pconf) == FALSE)
			return FALSE;

		_warn_template_arg(_pkg_type, "pkg-type");
		_warn_template_arg(_pkg_id, "pkg-id");
		_warn_template_arg(_pkg_version, "pkg-version");
		_warn_template_arg(_pkg_attribute, "pkg-attribute");
		_warn_template_arg(_pkg_region, "pkg-region");
	}
	else
	{
		if(_get_hex_arg(_pkg_type, "an update package type", &v) == FALSE)
			return FALSE;
		pconf->type = (u32)v;

		if(_get_hex_arg(_pkg_id, "an update package id", &pconf->id) == FALSE)
			return FALSE;
		if(_get_hex_arg(_pkg_version, "an update package version", &pconf->data_version) == FALSE)
			return FALSE;

		if(_get_hex_arg(_pkg_attribute, "an update package attribute", &v) == FALSE)
			return FALSE;
		pconf->attribute = (u32)v;

		if(_get_hex_arg(_pkg_region, "an update package region", &v) == FALSE)
			return FALSE;
		pconf->region = (u32)v;

		//Defaults without a template.
		pconf->image_offset = 0;
		pconf->chunk_offset = 0;
		pconf->current_chunk = 1;
		pconf->chunks_total = 1;
	}

	//Image offset and chunk fields may always be overridden.
	if(_get_hex_arg_opt(_pkg_image_offset, "update package image offset", pconf->image_offset, &pconf->image_offset) == FALSE)
		return FALSE;
	if(_get_hex_arg_opt(_pkg_chunk_offset, "update package chunk offset", pconf->chunk_offset, &pconf->chunk_offset) == FALSE)
		return FALSE;
	if(_get_hex_arg_opt(_pkg_current_chunk, "update package current chunk", pconf->current_chunk, &pconf->current_chunk) == FALSE)
		return FALSE;
	if(_get_hex_arg_opt(_pkg_chunks_total, "update package chunks total", pconf->chunks_total, &pconf->chunks_total) == FALSE)
		return FALSE;

	if(pconf->type < 1 || pconf->type > 8)
	{
		printf("[*] Error: Update package type must be 1 to 8.\n");
		return FALSE;
	}

	if(pconf->current_chunk == 0 || pconf->current_chunk > pconf->chunks_total)
	{
		printf("[*] Error: Current chunk must be 1 to chunks total.\n");
		return FALSE;
	}

	_LOG_VERBOSE("Using:\n");
	_IF_VERBOSE(printf(" Type          0x%08X\n", pconf->type));
	_IF_VERBOSE(printf(" Id            0x%016llX\n", pconf->id));
	_IF_VERBOSE(printf(" Data Version  0x%016llX\n", pconf->data_version));
	_IF_VERBOSE(printf(" Attribute     0x%08X\n", pconf->attribute));
	_IF_VERBOSE(printf(" Region        0x%08X\n", pconf->region));
	_IF_VERBOSE(printf(" Image Offset  0x%016llX\n", pconf->image_offset));
	_IF_VERBOSE(printf(" Chunk Offset  0x%016llX\n", pconf->chunk_offset));
	_IF_VERBOSE(printf(" Current Chunk 0x%016llX\n", pconf->current_chunk));
	_IF_VERBOSE(printf(" Chunks Total  0x%016llX\n", pconf->chunks_total));

	return TRUE;
}

void frontend_print_infos(s8 *file)
{
	u8 *buf = _read_buffer(file, NULL);
	if(buf != NULL)
	{
		sce_buffer_ctxt_t *ctxt = sce_create_ctxt_from_buffer(buf);
		if(ctxt != NULL)
		{
			u8 *meta_info = NULL;
			if(_meta_info != NULL)
			{
				if(strlen(_meta_info) != 0x40*2)
				{
					printf("[*] Error: Metadata info needs to be 64 bytes.\n");
					return;
				}
				meta_info = _x_to_u8_buffer(_meta_info);
			}

			u8 *keyset = NULL;
			if(_keyset != NULL)
			{
				if(strlen(_keyset) != (0x20 + 0x10 + 0x15 + 0x28 + 0x01)*2)
				{
					printf("[*] Error: Keyset has a wrong length.\n");
					return;
				}
				keyset = _x_to_u8_buffer(_keyset);
			}

			//Checking for unencrypted header.
			bool is_header_unencrypted = is_cert_header_encrypted(ctxt);
			if(is_header_unencrypted == TRUE)
				printf("[*] Unencrypted certified file detected.\n");

			if(_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE)
				printf("[*] Fake certified file detected.\n");
			else
			{
				if(is_header_unencrypted == FALSE)
				{
					if(sce_decrypt_header(ctxt, meta_info, keyset))
					{
						_LOG_VERBOSE("Header decrypted.\n");
						if(sce_decrypt_data(ctxt))
							_LOG_VERBOSE("Data decrypted.\n");
						else
							printf("[*] Warning: Could not decrypt data.\n");
					}
					else
						printf("[*] Warning: Could not decrypt header.\n");
				}
			}
            // Print CF Header
			cf_print_info(stdout, ctxt);

			//Print Extended Header
			cf_ext_print_info(stdout, ctxt);

			//Print Encrypted Header
			sce_print_encrypted_info(stdout, ctxt, keyset);

			//Print File Info
			if(_ES16(ctxt->cfh->category) == CF_CATEGORY_RVK && ctxt->mdec == TRUE)
				rvk_print(stdout, ctxt);
			else if(_ES16(ctxt->cfh->category) == CF_CATEGORY_SPP && ctxt->mdec == TRUE)
				spp_print(stdout, ctxt);
			else if(_ES16(ctxt->cfh->category) == CF_CATEGORY_PKG && ctxt->mdec == TRUE)
				pkg_print(stdout, ctxt);
			
			free(ctxt);
		}
		else
			printf("[*] Error: Could not process %s\n", file);
		free(buf);
	}
	else
		printf("[*] Error: Could not load %s\n", file);
}

void frontend_decrypt(s8 *file_in, s8 *file_out)
{
	bool is_header_decrypted = FALSE, is_data_decrypted = FALSE, is_cert_file_unencrypted = FALSE;
	u8 *buf = _read_buffer(file_in, NULL);

	if(buf != NULL)
	{
		sce_buffer_ctxt_t *ctxt = sce_create_ctxt_from_buffer(buf);
		if(ctxt != NULL)
		{
			u8 *meta_info = NULL;
			if(_meta_info != NULL)
			{
				if(strlen(_meta_info) != 0x40*2)
				{
					printf("[*] Error: Metadata info needs to be 64 bytes.\n");
					return;
				}
				meta_info = _x_to_u8_buffer(_meta_info);
			}

			u8 *keyset = NULL;
			if(_keyset != NULL)
			{
				if(strlen(_keyset) != (0x20 + 0x10 + 0x15 + 0x28 + 0x01)*2)
				{
					printf("[*] Error: Keyset has a wrong length.\n");
					return;
				}
				keyset = _x_to_u8_buffer(_keyset);
			}

			//Checking for unencrypted header.
			
			is_cert_file_unencrypted = is_cert_header_encrypted(ctxt);
			if(is_cert_file_unencrypted == TRUE)
				printf("[*] Unencrypted certified file detected.\n");
			
			//Decrypt header.
			if((_ES16(ctxt->cfh->attribute) != ATTRIBUTE_FAKE_CERTIFIED_FILE) && (is_cert_file_unencrypted == FALSE))
				is_header_decrypted = sce_decrypt_header(ctxt, meta_info, keyset);

			if ((_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE) || is_header_decrypted || is_cert_file_unencrypted)
			{
				if((_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE) || is_cert_file_unencrypted)
					_LOG_VERBOSE("Header is not encrypted.\n");
				else
					_LOG_VERBOSE("Header decrypted.\n");
				
				//Decrypt data.
				if((_ES16(ctxt->cfh->attribute) != ATTRIBUTE_FAKE_CERTIFIED_FILE) && (is_cert_file_unencrypted == FALSE))
					is_data_decrypted = sce_decrypt_data(ctxt);
				
				if ((_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE) || is_data_decrypted || is_cert_file_unencrypted)
				{
					if((_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE) || is_cert_file_unencrypted)
						_LOG_VERBOSE("Data is not encrypted.\n");
					else
						_LOG_VERBOSE("Data decrypted.\n");
					
					if(_ES16(ctxt->cfh->category) == CF_CATEGORY_SELF)
					{
						if(_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE)
						{
							if(fself_write_to_elf(ctxt, file_out) == TRUE)
								printf("[*] ELF written to %s.\n", file_out);
							else
								printf("[*] Error: Could not write ELF.\n");
						}
						else
						{
							if(self_write_to_elf(ctxt, file_out) == TRUE)
								printf("[*] ELF written to %s.\n", file_out);
							else
								printf("[*] Error: Could not write ELF.\n");
						}
					}
					else if(_ES16(ctxt->cfh->category) == CF_CATEGORY_RVK)
					{
						if(_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE)
						{
							//TODO, fake revoke list
						}
						else
						{
							if(_write_buffer(file_out, ctxt->scebuffer + _ES64(ctxt->metash[0].data_offset), 
								(size_t)(_ES64(ctxt->metash[0].data_size) + _ES64(ctxt->metash[1].data_size))))
								printf("[*] RVK written to %s.\n", file_out);
							else
								printf("[*] Error: Could not write RVK.\n");
						}
					}
					else if(_ES16(ctxt->cfh->category) == CF_CATEGORY_PKG)
					{
						if(pkg_write_to_bin(ctxt, file_out) == TRUE)
							printf("[*] PKG content written to %s.\n", file_out);
						else
							printf("[*] Error: Could not write PKG content.\n");
					}
					else if(_ES16(ctxt->cfh->category) == CF_CATEGORY_SPP)
					{
						if(_ES16(ctxt->cfh->attribute) == ATTRIBUTE_FAKE_CERTIFIED_FILE)
						{
							//TODO, fake security policy profile
						}
						else
						{
							if(_write_buffer(file_out, ctxt->scebuffer + _ES64(ctxt->metash[0].data_offset), 
								(size_t)(_ES64(ctxt->metash[0].data_size) + _ES64(ctxt->metash[1].data_size))))
								printf("[*] SPP written to %s.\n", file_out);
							else
								printf("[*] Error: Could not write SPP.\n");
						}
					}
				}
				else
					printf("[*] Error: Could not decrypt data.\n");
			}
			else
				printf("[*] Error: Could not decrypt header.\n");
			free(ctxt);
		}
		else
			printf("[*] Error: Could not process %s\n", file_in);
		free(buf);
	}
	else
		printf("[*] Error: Could not load %s\n", file_in);
}

void frontend_encrypt(s8 *file_in, s8 *file_out)
{
	bool can_compress = FALSE;
	self_config_t sconf;
	sce_buffer_ctxt_t *ctxt;
	u32 file_len = 0;
	u8 *file;

	if(_category == NULL)
	{
		printf("[*] Error: Please specify a category.\n");
		return;
	}

	//Only the SELF path fills it; keep it defined for the NPDRM check below.
	memset(&sconf, 0, sizeof(self_config_t));

	u8 *keyset = NULL;
	if(_keyset != NULL)
	{
		if(strlen(_keyset) != (0x20 + 0x10 + 0x15 + 0x28 + 0x01)*2)
		{
			printf("[*] Error: Keyset has a wrong length.\n");
			return;
		}
		keyset = _x_to_u8_buffer(_keyset);
	}

	if((file = _read_buffer(file_in, &file_len)) == NULL)
	{
		printf("[*] Error: Could not read %s.\n", file_in);
		return;
	}

	if(strcmp(_category, "SELF") == 0)
	{
		if(_program_type == NULL && _template == NULL)
		{
			printf("[*] Error: Please specify a program type.\n");
			return;
		}

		if(_template != NULL)
		{
			//Use a template SELF to fill the config.
			if(_fill_self_config_template(_template, &sconf) == FALSE)
				return;
		}
		else
		{
			//Fill the config from command line arguments.
			if(_fill_self_config(&sconf) == FALSE)
				return;
		}

		if(sconf.program_type == PROGRAM_TYPE_NPDRM)
			if(_fill_npdrm_config(&sconf) == FALSE)
				return;

		ctxt = sce_create_ctxt_build_self(file, file_len);
		if(self_build_self(ctxt, &sconf) == TRUE)
			printf("[*] SELF built.\n");
		else
		{
			printf("[*] Error: SELF not built.\n");
			return;
		}

		//SPU SELFs may not be compressed.
		if(!(sconf.program_type == PROGRAM_TYPE_LDR || sconf.program_type == PROGRAM_TYPE_ISO))
			can_compress = TRUE;
	}
	else if(strcmp(_category, "RVK") == 0)
	{
		printf("soon...\n");
		return;
	}
	else if(strcmp(_category, "PKG") == 0)
	{
		pkg_config_t pconf;

		if(_fill_pkg_config(&pconf) == FALSE)
			return;

		ctxt = sce_create_ctxt_build_pkg();
		if(ctxt == NULL || pkg_build_pkg(ctxt, &pconf, file, file_len) == FALSE)
		{
			printf("[*] Error: PKG not built.\n");
			return;
		}
		printf("[*] PKG built.\n");

		//PKG content may be compressed.
		can_compress = TRUE;
	}
	else if(strcmp(_category, "SPP") == 0)
	{
		printf("soon...\n");
		return;
	}
	else
	{
		printf("[*] Error: Unknown category %s.\n", _category);
		return;
	}

	//Compress data if wanted.
	if(_compress_data != NULL && strcmp(_compress_data, "TRUE") == 0)
	{
		if(can_compress == TRUE)
		{
			sce_compress_data(ctxt);
			printf("[*] Data compressed.\n");
		}
		else
			printf("[*] Warning: This type of file will not be compressed.\n");
	}

	//Layout and encrypt context.
	sce_layout_ctxt(ctxt);
	if(sce_encrypt_ctxt(ctxt, keyset) == TRUE)
		printf("[*] Data encrypted.\n");
	else
	{
		printf("[*] Error: Data not encrypted.\n");
		return;
	}

	//Write file.
	if(sce_write_ctxt(ctxt, file_out) == TRUE)
	{
		printf("[*] %s written.\n", file_out);
		//Add NPDRM footer signature.
		if(sconf.program_type == PROGRAM_TYPE_NPDRM && _add_sig != NULL && strcmp(_add_sig, "TRUE") == 0)
		{
			if(np_sign_file(file_out) == TRUE)
				printf("[*] Added NPDRM footer signature.\n");
			else
				printf("[*] Error: Could not add NPDRM footer signature.\n");
		}
	}
	else
		printf("[*] Error: %s not written.\n", file_out);
}

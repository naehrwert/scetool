/*
* Copyright (c) 2011-2013 by naehrwert
* This file is released under the GPLv2.
*/
#define _CRT_SECURE_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "types.h"
#include "sce.h"
#include "pkg.h"
#include "util.h"

void _print_update_package_header(FILE *fp, update_package_header_t *h)
{
	fprintf(fp, "[*] Update Package Header:\n");
	fprintf(fp, " Header Version  0x%08X\n", _ES32(h->header_version));
	fprintf(fp, " Update Type     0x%08X\n", _ES32(h->type));
	fprintf(fp, " Id              0x%016llX\n", _ES64(h->id));
	fprintf(fp, " Data Version    0x%016llX\n", _ES64(h->data_version));
	fprintf(fp, " Data Size       0x%016llX\n", _ES64(h->data_size));
	fprintf(fp, " Comp Size       0x%016llX\n", _ES64(h->comp_size));
	fprintf(fp, " Attribute       0x%08X\n", _ES32(h->attribute));
	fprintf(fp, " Region          0x%08X\n", _ES32(h->region));
	fprintf(fp, " Image Offset    0x%016llX\n", _ES64(h->image_offset));
}

void _print_update_package_contents_header(FILE *fp, update_package_contents_header_t *h)
{
	fprintf(fp, "[*] Update Package Contents Header:\n");
	fprintf(fp, " Header Version  0x%016llX\n", _ES64(h->header_version));
	fprintf(fp, " Header Size     0x%016llX\n", _ES64(h->header_size));
	fprintf(fp, " Chunk Offset    0x%016llX\n", _ES64(h->chunk_offset));
	fprintf(fp, " Chunk Size      0x%016llX\n", _ES64(h->chunk_size));
	fprintf(fp, " Current Chunk   0x%016llX\n", _ES64(h->current_chunk));
	fprintf(fp, " Chunks Total    0x%016llX\n", _ES64(h->chunks_total));
}

/*! Find the data of the first segment with the given type, or NULL. */
u8 *pkg_find_segment(sce_buffer_ctxt_t *ctxt, u32 segment_type)
{
	u32 i;
	segment_certification_header_t *sch = ctxt->metash;

	for(i = 0; i < _ES32(ctxt->metah->section_count); i++)
		if(_ES32(sch[i].segment_type) == segment_type)
			return ctxt->scebuffer + _ES64(sch[i].data_offset);

	return NULL;
}

void pkg_print(FILE *fp, sce_buffer_ctxt_t *ctxt)
{
	u8 *pkgh = pkg_find_segment(ctxt, SEGMENT_TYPE_UPDATE_PACKAGE_HEADER);
	u8 *pkgch = pkg_find_segment(ctxt, SEGMENT_TYPE_UPDATE_PACKAGE_CONTENTS_HEADER);

	//Fall back to the usual layout (header, then contents header 0x40 bytes later).
	if(pkgh == NULL)
		pkgh = ctxt->scebuffer + _ES64(ctxt->cfh->file_offset);
	if(pkgch == NULL)
		pkgch = pkgh + 0x40;

	//Print PKG infos.
	_print_update_package_header(fp, (update_package_header_t *)pkgh);
	_print_update_package_contents_header(fp, (update_package_contents_header_t *)pkgch);
}

bool pkg_write_to_bin(sce_buffer_ctxt_t *ctxt, const s8 *bin_out)
{
	FILE *fp;
	u32 i;

	//Check for PKG.
	if(_ES16(ctxt->cfh->category) != CF_CATEGORY_PKG)
		return FALSE;

	if((fp = fopen(bin_out, "wb")) == NULL)
		return FALSE;

	//Write PKG content.
	segment_certification_header_t *sch = ctxt->metash;
	update_package_header_t *pkgh = (update_package_header_t *)pkg_find_segment(ctxt, SEGMENT_TYPE_UPDATE_PACKAGE_HEADER);
	if(pkgh == NULL)
		pkgh = (update_package_header_t *)(ctxt->scebuffer + _ES64(ctxt->cfh->file_offset));

	bool res = TRUE;

	for(i = 0; i < _ES32(ctxt->metah->section_count); i++)
	{
		if(_ES32(sch[i].segment_type) == SEGMENT_TYPE_UPDATE_PACKAGE)
		{
			if(_ES32(sch[i].comp_algorithm) == COMP_ALGORITHM_ZLIB)
			{
				u8 *data = (u8 *)malloc((size_t)_ES64(pkgh->data_size));
				if(data == NULL)
				{
					res = FALSE;
					break;
				}

				_zlib_inflate(ctxt->scebuffer + _ES64(sch[i].data_offset), _ES64(sch[i].data_size), data, _ES64(pkgh->data_size));
				fseek(fp, 0, SEEK_SET);
				fwrite(data, sizeof(u8), (size_t)_ES64(pkgh->data_size), fp);
				free(data);
			}
			else
			{
				fseek(fp, 0, SEEK_SET);
				fwrite(ctxt->scebuffer + _ES64(sch[i].data_offset), sizeof(u8), (size_t)(_ES64(sch[i].data_size)), fp);
			}
		}
	}

	fclose(fp);
	return res;
}
/*! Fill a PKG segment certification header. */
static void _pkg_set_segment(sce_buffer_ctxt_t *ctxt, u32 idx, u32 segment_type, bool encrypted)
{
	ctxt->metash[idx].segment_type = _ES32(segment_type);
	//PKG segment ids match the segment types (1, 2, 3).
	ctxt->metash[idx].segment_id = _ES32(segment_type);
	ctxt->metash[idx].sign_algorithm = _ES32(SIGN_ALGORITHM_SHA1_HMAC);
	ctxt->metash[idx].enc_algorithm = _ES32(encrypted == TRUE ? ENC_ALGORITHM_AES128_CTR : ENC_ALGORITHM_PLAIN);
	ctxt->metash[idx].comp_algorithm = _ES32(COMP_ALGORITHM_PLAIN);
}

bool pkg_build_pkg(sce_buffer_ctxt_t *ctxt, pkg_config_t *pconf, u8 *data, u32 data_len)
{
	update_package_header_t *pkgh;
	update_package_contents_header_t *pkgch;

	//Key revision.
	ctxt->cfh->attribute = _ES16(pconf->key_revision);

	pkgh = (update_package_header_t *)malloc(sizeof(update_package_header_t));
	pkgch = (update_package_contents_header_t *)malloc(sizeof(update_package_contents_header_t));
	ctxt->metash = (segment_certification_header_t *)malloc(sizeof(segment_certification_header_t) * 3);
	if(pkgh == NULL || pkgch == NULL || ctxt->metash == NULL)
		return FALSE;

	memset(pkgh, 0, sizeof(update_package_header_t));
	memset(pkgch, 0, sizeof(update_package_contents_header_t));
	memset(ctxt->metash, 0, sizeof(segment_certification_header_t) * 3);

	//Update package header.
	pkgh->header_version = _ES32(UPDATE_PACKAGE_HEADER_VERSION);
	pkgh->type = _ES32(pconf->type);
	pkgh->id = _ES64(pconf->id);
	pkgh->data_version = _ES64(pconf->data_version);
	pkgh->data_size = _ES64((u64)data_len);
	//Set to the final (possibly compressed) size in pkg_fixup_ctxt.
	pkgh->comp_size = _ES64((u64)data_len);
	pkgh->attribute = _ES32(pconf->attribute);
	pkgh->region = _ES32(pconf->region);
	pkgh->image_offset = _ES64(pconf->image_offset);

	//Update package contents header.
	pkgch->header_version = _ES64(UPDATE_PACKAGE_CONTENTS_HEADER_VERSION);
	pkgch->header_size = _ES64((u64)sizeof(update_package_contents_header_t));
	pkgch->chunk_offset = _ES64(pconf->chunk_offset);
	pkgch->chunk_size = _ES64((u64)data_len);
	pkgch->current_chunk = _ES64(pconf->current_chunk);
	pkgch->chunks_total = _ES64(pconf->chunks_total);

	//Sections: header and contents header are plain, content is encrypted and may be compressed.
	sce_add_data_section(ctxt, pkgh, sizeof(update_package_header_t), FALSE);
	_pkg_set_segment(ctxt, 0, SEGMENT_TYPE_UPDATE_PACKAGE_HEADER, FALSE);

	sce_add_data_section(ctxt, pkgch, sizeof(update_package_contents_header_t), FALSE);
	_pkg_set_segment(ctxt, 1, SEGMENT_TYPE_UPDATE_PACKAGE_CONTENTS_HEADER, FALSE);

	sce_add_data_section(ctxt, data, data_len, TRUE);
	_pkg_set_segment(ctxt, 2, SEGMENT_TYPE_UPDATE_PACKAGE, TRUE);

	ctxt->metah->section_count = _ES32(3);

	return TRUE;
}

void pkg_fixup_ctxt(sce_buffer_ctxt_t *ctxt)
{
	sce_section_ctxt_t *hsec = NULL, *csec = NULL;
	update_package_header_t *pkgh;

	//First section is the update package header, last one is the content.
	LIST_FOREACH(iter, ctxt->secs)
	{
		if(hsec == NULL)
			hsec = (sce_section_ctxt_t *)iter->value;
		csec = (sce_section_ctxt_t *)iter->value;
	}

	if(hsec == NULL || csec == NULL)
		return;

	pkgh = (update_package_header_t *)hsec->buffer;

	//Size of the content as stored in the file (compressed or not).
	pkgh->comp_size = _ES64((u64)csec->size);

	//File size covers the decompressed package: both headers plus the content.
	ctxt->cfh->file_size = _ES64(sizeof(update_package_header_t) + sizeof(update_package_contents_header_t) + _ES64(pkgh->data_size));
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <errno.h>
#include <time.h>
#include <ogc/machine/processor.h>
#include <ogc/video.h>
#include <ogc/system.h>
#include <ogc/cache.h>
#include <ogc/lwp_watchdog.h>
#include <ogc/ios.h>
#include <ogc/ipc.h>
#include <ogc/es.h>
#include <ogc/isfs.h>

#include "config.h"
#include "common.h"
#include "video.h"
#include "pad.h"
#include "sys.h"
#include "prodinfo.h"
#include "keys.h"
#include "flash.h"
#include "sha.h"
#include "realcode.h"

#ifndef NANDDUMPER_READ_TEST
#include <fat.h>
#include "fatMounter.h"
#endif


void __exception_setreload(unsigned seconds);

// called down in SYS_PreMain
int __IOS_LoadStartupIOS(void) {
#ifdef NANDDUMPER_FORCE_IOS
	uint8_t versions[] = { NANDDUMPER_FORCE_IOS, 0 };
#else
	uint8_t versions[] = { 58, 0 };
#endif
	int ret = __ES_Init();
	if (ret < 0)
		return ret;

	int target = IOS_GetVersion();

	for (uint8_t *i = versions; *i; i++) {
		uint64_t tid = 0x0000000100000000 | *i;
		uint32_t x = 0;
		// The older IOSes only have the TMD view functions. Be nice.
		int ret = ES_GetTMDViewSize(tid, &x);
		// 3 contents is a stub. stubs still have FS, so maaaybe we can work with them, but they have no ES*, so we can't leave. Not normally, anyways.
		if (ret < 0 || x == offsetof(tmd_view, contents[3]))
			continue;

		ret = ES_GetNumTicketViews(tid, &x);
		// System titles (1-2 ~ 1-257) only have 1 ticket.
		if (ret < 0 || x != 1)
			continue;

		target = *i;
		break;
	}

	return IOS_ReloadIOS(target);
}

int patch_flash_access() {
	/*
	 * Three things can happen here.
	 * >= 0: /dev/flash access is enabled.
	 * -6:   /dev/flash access is disabled, the IOS does not check for flash.
	 * -106: /dev/flash access is disabled, but the IOS does check for flash.
	 *
	 * Honestly, I'm not sure why they didn't hit the -6 as soon as the strncmp with /dev/ succeeded. Who is creating files under such a directory?
	 */
	int fd = IOS_Open("/dev/flash", 0);
	if (fd >= 0) {
		puts("(/dev/flash is already accessible, how?)");

		IOS_Close(fd);
		return 0;
	}

	void* fs_text_va = (void *)0x20000000;
	void* fs_text = (void *)MEM_PHYSICAL_TO_K0(IOS_VirtualToPhysical(fs_text_va));
	int translate_offset = fs_text_va - fs_text;

	static const uint16_t patternA[] = { // new
		0x2300, // mov r3, #0
		0x2b01, // cmp r3, #1
		0xd102, // bne 0x8
		        // bl FS_OpenInterface
	};

	static const uint16_t patternB[] = { // old
		0x4643, // mov r3, r8
		0x2b01, // cmp r3, #1
		0xd102, // bne 0x8
		        // bl FS_OpenInterface
	};

	static const uint16_t pattern2[] = {
		0x68ab, // ldr r3, [r5, #0x8] @ request->open.uid
		0x2b00, // cmp r3, #0x0 @ (root)
		0xd002, // beq 0x8
		0x2001, // mov r0,#1
		0x4240, // rsb r0,r0 @ -1 (EPERM)
		0xe008, // b 0xa
		        // bl FS_OpenBoot2
	};

	uint16_t* pc = memmem(fs_text, 0x8000, patternA, sizeof patternA);
	if (!pc) {
		pc = memmem(fs_text, 0x8000, patternB, sizeof patternB);
		if (!pc) {
			errorf("Could not find stubbed /dev/flash check");
			return -1;
		}
	}

	pc += 3;

	/* https://graphics.stanford.edu/~seander/bithacks.html#FixedSignExtend */
	int x = ((pc[0] & 0x7FF) << 11) | (pc[1] & 0x7FF);
	int m = 1 << 21;
	int dst = (x ^ m) - m;

	uint16_t* FS_OpenFlash = pc + 2 + dst;
	// printf("FS_OpenFlash = %p\n", FS_OpenFlash);

	pc = memmem(pc, 0x100, pattern2, sizeof pattern2);
	if (!pc) {
		errorf("Where is the /dev/boot2 uid check?");
		return -2;
	}
	pc += 6;

	char* thestring = NULL;
	if (fd == -6) {
		thestring = memmem(fs_text, 0x8000, (const char[9]){"\0boot2"}, 8);
		if (!thestring++) {
			errorf("Could not find the string");
			return -3;
		}

		strcpy(thestring, "flash");
	} else if (fd == -106) {
		thestring = memmem(fs_text, 0x8000, (const char[16]){"flash\0\0\0boot2"}, 16);
		if (!thestring) {
			errorf("Could not find the string");
			return -4;
		}

		strcpy(thestring + 0, "boot2");
		strcpy(thestring + 8, "flash");
	} else {
		// Gcc syfm about trigraphs bro please
		errorf("IOS_Open(/dev/flash) returned %i(?\?)\n", fd);
		return fd;
	}


	dst = FS_OpenFlash - (pc + 2);
	pc[0] = 0xF000 | ((dst >> 11) & 0x7FF);
	pc[1] = 0xF800 | (dst & 0x7FF);
	DCFlushRange(pc, 4);

	DCFlushRange(thestring, 32);
	IOS_InvalidateICache();
	IOS_InvalidateDCache(thestring + translate_offset, 32);

	return 0;
}

#ifndef NANDDUMPER_READ_TEST
int do_nand_backup(const char* nand_path, KeysBin* keys)
#else
int do_nand_backup()
#endif
{
	int ret;

	ret = Flash_Init();
	if (ret < 0) {
		print_error("Flash_Init", ret);
		return ret;
	}

	FlashSizeInfo nandsize = {};
	Flash_GetSizeInfo(&nandsize);

	unsigned int buffer_cnt = 8;
	unsigned int page_spare_sz   = FLASH_SHIFT(nandsize.page_size) + FLASH_SHIFT(nandsize.spare_size);
	unsigned int pages_per_block = nandsize.block_size - nandsize.page_size;
	unsigned int block_spare_sz  = FLASH_SHIFTM(page_spare_sz, pages_per_block);
	unsigned int n_blocks        = FLASH_SHIFT(nandsize.nand_size - nandsize.block_size);
	unsigned int buffer_sz       = block_spare_sz * buffer_cnt;

	uint8_t* buffer = aligned_alloc(0x40, buffer_sz);
	if (!buffer) {
		errorf("Memory allocation failed");
		ret = -ENOMEM;
		goto out;
	}

#ifndef NANDDUMPER_READ_TEST
	struct statvfs fs;
	ret = statvfs(nand_path, &fs);
	if (ret < 0) {
		perror("statvfs");
		goto out;
	}

	unsigned int file_sz = block_spare_sz * n_blocks;
	if ((fs.f_bsize * fs.f_bfree) <= file_sz) {
		printf("Not enough space available on %.*s\n", strcspn(nand_path, ":/") + 1, nand_path);
		printf("At least %uMiB free space is required!\n", file_sz >> 20);
		goto out;
	}

	FILE* fp = fopen(nand_path, "wb");
	if (!fp) {
		perror("fopen");
		goto out;
	}

	if (fseek(fp, file_sz, SEEK_SET) < 0) {
		perror("fseek");
		goto cancel_backup;
	}

	if (!fwrite(keys, sizeof *keys, 1, fp) /* force expand the file(?) */) {
		perror("fwrite");
		goto cancel_backup;
	}

	fseek(fp, 0, SEEK_SET);

	ShaContext sha = {};
	uint32_t hash[5] = {};
	Sha_Init(&sha);

	uint64_t want_exit_time = 0;
#endif

	uint64_t start = gettime();
	uint64_t lastupdate = 0;
	char progress_text[80];
	puts("Press (hold?) HOME/START/EJECT to stop.");

	for (unsigned int i = 0; i < n_blocks; i++) {
		uint8_t *ptr_block = buffer + ((i % buffer_cnt) * block_spare_sz);

		for (unsigned int j = 0; j < FLASH_SHIFT(pages_per_block); j++) {
			uint8_t* ptr_page = ptr_block + (j * page_spare_sz);

			// I wrote Flash_ReadBlock, but it's kind of tough to work out using that while nicely printing progress on screen, while specifying what read "abnormalities" occur. Also without assuming "pages per block" is "64".
			ret = Flash_ReadPage(FLASH_SHIFTM(i, pages_per_block) + j, true, ptr_page);

			// FS checks this in the first 2 pages of a block
			if (j < 2) {
				// Bad blocks seem to read as all 0, and ECC for all zeroes is 0, so we probably won't get ECC_CRIT. But let's be normal.
				// Oh by the way. Erased pages read as all 1, but ECC for all 1 is 0, and the stored ECC is all 1, so we get ECC_CRIT. Lol.
				// Ig it's fair that this wasn't checked in IOS, I mean like if you're the filesystem driver and you read an erased page.... read a WHAT??? there's supposed to be data here dude wtf?
				if (ret == 0 || ret == FLASH_ECC_CRIT) {
					uint8_t check_byte = ptr_page[FLASH_SHIFT(nandsize.page_size) + nandsize.check_byte_ofs];
					if (check_byte != 0xFF) {
						printf_clearln("Block %u: Marked as bad\n", i);
						memset(ptr_block, 0, block_spare_sz);
						break;
					}
				}
			}

			if (ret == FLASH_ECC) {
				printf_clearln("Block %u: Corrected page %u\n", i, j);
			} else if (ret == FLASH_ECC_CRIT) {
				printf_clearln("Block %u: Uncorrectable page %u\n", i, j);
			} else if (ret == FLASH_EIO) {
				printf_clearln("Block %u (page %u): NAND interface error (what?)\n", i, j);
			} else if (ret < 0) {
				printf_clearln("Block %u (page %u): Unknown error %i\n", i, j, ret);
			}
		}


#ifndef NANDDUMPER_READ_TEST
		Sha_Update(&sha, ptr_block, block_spare_sz);
		unsigned write_cnt = (i % buffer_cnt) + 1;
		if (write_cnt == buffer_cnt || i + 1 >= n_blocks) {
			// Time to write
			// Retrying is not worth it
			// Actually let's give retrying another shot
			// Nevermind it won't work because fatfs keeps track of errors on it's own fuck
			// int tries = 0, max = 3;
			if (!fwrite(buffer, block_spare_sz * write_cnt, 1, fp)) {
				perror("fwrite");

				// if (++tries > max)
				sprintf(progress_text, "[ %4u / %4u ] Failed...", i + 1, n_blocks);
				progressbar95(progress_text, CONSOLE_COLOR_RED, i + 1, n_blocks);
				goto cancel_backup;
/*
				int wait_time = tries * 10;
				printf("Trying again in %us (try %i/%i). Press any button to skip.", wait_time, tries, max);
				uint64_t time_start = gettime();
				while (diff_sec(time_start, gettime()) < wait_time) {
					for (int i = 0; i < 4; i++)
						VIDEO_WaitVSync();

					input_scan();
					if (input_read(0))
						break;
				}

				printf_clearln("Trying again. (try %i/%i)\n", tries, max);
*/
			}
		}
#endif

		if (diff_msec(lastupdate, gettime()) >= 200 || (i + 1) == n_blocks) {
			lastupdate = gettime();

			int elapsed_ms = diff_msec(start, lastupdate);
			// only calculate the ETA 3 seconds in
			if (elapsed_ms < 3000) {
				sprintf(progress_text, "[ %4u / %4u ]", i + 1, n_blocks);
			}
			else {
				// okay, how far have we gotten in how much time
				int time_per_block_ms = elapsed_ms / (i + 1);

				// now, multiply that by the blocks left
				int eta_remaining_ms = time_per_block_ms * (n_blocks - (i + 1));
				int eta_remaining_sec = eta_remaining_ms / 1000;

				sprintf(progress_text, "[ %4u / %4u ] ETA %02u:%02u", i + 1, n_blocks, eta_remaining_sec / 60, eta_remaining_sec % 60);
			}

			progressbar95(progress_text, CONSOLE_COLOR_GREEN, i + 1, n_blocks);
		}

		input_scan();
		if (input_read(INPUT_HOME | INPUT_START | INPUT_EJECT)) {
			// Time to exit
#ifndef NANDDUMPER_READ_TEST
			uint64_t time_now = gettime();
			unsigned int time_diff = diff_sec(want_exit_time, time_now);
			if (time_diff >= 15)
			{
				printf(CONSOLE_ESC(37;2m) "(Press that again in 1-15s.)" CONSOLE_RESET "\n");
				want_exit_time = time_now;
			}
			else if (time_diff > 1)
#endif
			{
				// printf_clearln("Cancelled by user.\n");
				sprintf(progress_text, "[ %4u / %4u ] Cancelled by user.", i + 1, n_blocks);
				progressbar95(progress_text, CONSOLE_COLOR_YELLOW, i + 1, n_blocks);
				goto cancel_backup;
			}
		}
	}

#ifndef NANDDUMPER_READ_TEST
	memcpy(buffer, keys, sizeof(KeysBin));
	Sha_Update(&sha, buffer, sizeof(KeysBin));
	Sha_Finish(&sha, hash);

	fwrite(buffer, sizeof(KeysBin), 1, fp);
	fclose(fp);

	// printf("\n\nFinal SHA1 hash: %08x%08x%08x%08x%08x\n", hash[0], hash[1], hash[2], hash[3], hash[4]);
	{
		char* sha_path = alloca(strlen(nand_path) + 16);
		strcpy(sha_path, nand_path);
		strcat(sha_path, ".sha1");
		FILE* fp_sha = fopen(sha_path, "wb");
		if (!fp_sha) {
			perror("fopen(.sha1)");
		} else {
			fwrite(hash, sizeof hash, 1, fp_sha);
			fclose(fp_sha);
		}

		const char* ptr_fname = strrchr(nand_path, '/');
		if (!ptr_fname++) ptr_fname = nand_path;

		strcpy(sha_path + (ptr_fname - nand_path), "sha1sums.txt");
		fp_sha = fopen(sha_path, "a");
		if (!fp_sha) {
			perror("fopen(sha1sums.txt)");
		} else {
			fprintf(fp_sha, "%08x%08x%08x%08x%08x *%s\n", hash[0], hash[1], hash[2], hash[3], hash[4], ptr_fname);
			fclose(fp_sha);
		}
	}
#endif

	sprintf(progress_text, "[ %4u / %4u ] Finished! Took %.3fs.", n_blocks, n_blocks, diff_msec(start, gettime()) / 1.0e+3);
	progressbar95(progress_text, CONSOLE_COLOR_GREEN, n_blocks, n_blocks);
out:
	Flash_Close();
	free(buffer);
	return ret;

cancel_backup:
#ifndef NANDDUMPER_READ_TEST
	printf("Deleting %s. Sorry.\n", nand_path);
	fclose(fp);
	remove(nand_path);
#endif
	goto out;
}


#define _STR(X) #X
#define STR(X) _STR(X)
int main(void) {
	__exception_setreload(30);

#ifdef NANDDUMPER_READ_TEST
	puts(CONSOLE_BG_GREEN "nanddumper@IOS " STR(NANDDUMPER_REVISION) " by thepikachugamer" CONSOLE_RESET);
#else
	puts("nanddumper@IOS " STR(NANDDUMPER_REVISION) " by thepikachugamer");
#endif
	printf("running on IOS%uv%u (v%u.%u)\n\n", IOS_GetVersion(), IOS_GetRevision(), IOS_GetRevisionMajor(), IOS_GetRevisionMinor());

	// ?
	gConsole.windowHeight -= (gConsole.windowY = gConsole.cursorY);
	gConsole.cursorY = 1;

	input_init();
	ISFS_Initialize();
	ProductInfo_Init();

	int ret;
	uint32_t device_id = 0xFFFFFFFF;
	char model[16], serial[24];
	const char* type = ProductInfo_GetConsoleType(model);

	ES_GetDeviceID(&device_id);
	printf(
		"Console model: %s [%s]\n"
		"Console ID:    %08x\n"
		"Serial number: %s\n\n", type, model, device_id, ProductInfo_GetSerial(serial)
	);

	ret = realcode_init();
	if (ret < 0) {
		print_error("realcode_init", ret);
		goto out;
	}

	ret = patch_flash_access();
	if (ret < 0)
		goto out;

	realcode_close();

	KeysBin keys = {};
	sprintf(keys.comment,
		"nanddumper@IOS by thepikachugamer\n"

		"Console model: %s [%s]\n"
		"Console ID: %08x\n"
		"Serial number: %s\n\n"

		"thank you mkwcat <3", type, model, device_id, serial);

	ret = build_keys(&keys);
	if (ret != 0) {
		print_error("build keys.bin", ret);
	}


#ifndef NANDDUMPER_READ_TEST
	/* get the time... */
	time_t tm = 0;
	struct tm dt = {};
	char datestr[30];

	time(&tm);
	localtime_r(&tm, &dt);
	sprintf(datestr, "%02d%02d%02d", dt.tm_year + (1900 - 2000), dt.tm_mon + 1, dt.tm_mday);

	FATDevice* dev = NULL;
	if (!FATMount(&dev)) {
		puts("FATMount failed. Nothing much to do here anymore.");
		puts("Well, maybe a read test? Lol.");
		goto out;
	}

	if (!dev) {
		puts("[*] Choose a device to dump the NAND to.");

		int x = 0;
		while (true) {
			printf_clearln("[*] Device: < %s > ", devices[x].friendlyName);
			uint32_t buttons = input_wait(0);
			if (buttons & INPUT_LEFT) {
				if (x-- == 0) x = fat_num_devices;
			}
			else if (buttons & (INPUT_RIGHT | INPUT_POWER)) {
				if (++x == fat_num_devices) x = 0;
			}
			else if (buttons & (INPUT_A | INPUT_RESET)) {
				dev = &devices[x];
				break;
			}
			else if (buttons & (INPUT_START | INPUT_EJECT)) {
				break;
			}
		}

		putchar('\n');
		putchar('\n');
	}

	if (!dev) {
		puts("Operation cancelled by user.");
		fflush(stdout);
		goto out_nowait;
	}


	char filepath[100];
	sprintf(filepath, "%s:" BACKUP_DIR "/%s_keys.bin", dev->name, serial);
	for (char *base = filepath, *ptr = base; (ptr = strchr(ptr, '/')) != NULL; ptr++) {
		*ptr = '\0';
		if (mkdir(base, 0644) < 0 && errno != EEXIST) {
			perror(base);
			ret = -errno;
			goto out;
		}
		*ptr = '/';
	}

	struct stat st;
	if (stat(filepath, &st) < 0) { /* Don't update the keys if they're already there, waste of time */
		FILE* fp = fopen(filepath, "wb");

		if (fp == NULL) {
			perror("fopen(keys.bin)");
		} else {
			fwrite(&keys, sizeof keys, 1, fp);
			fclose(fp);
			printf("Saved keys to %s\n", filepath);
		}
	}

	for (int i = 0; i < 100; i++) {
		sprintf(filepath, "%s:" BACKUP_DIR "/%s_%s_nand_%02d.bin", dev->name, datestr, serial, i);

		if (stat(filepath, &st) < 0)
			break;
	}

	puts("Start the NAND backup now?");
	puts("Press HOME/START/EJECT to cancel. Press any other button to continue.\n");
	usleep(1e+5);
	if (input_wait(0) & (INPUT_START | INPUT_EJECT))
		goto out_nowait;


	cls();
	printf("Saving to %s\n", filepath);
	ret = do_nand_backup(filepath, &keys);
#else
	cls();
	ret = do_nand_backup();
#endif
out:
	puts("Press any button to exit.");
	input_wait(0);

out_nowait:
#ifndef NANDDUMPER_READ_TEST
	FATUnmount();
#endif
	input_shutdown();
	return ret;
}

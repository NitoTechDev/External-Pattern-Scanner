#include <windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <vector>

/*
External Scanner Analysis

Consists of a main scanner function that will be ran on each memory region.
Then from that main scanner function, we create an internal or external scanner depending on our needs.


=-=-=- CURRENT TASK -=-=-=
Focus on implementing Boyer-Moore within our current structure of scanning
Then, focus on reading the entire memory segment's .text so we only use a single readprocess function
*/



DWORD getProcId(const wchar_t* procName) {
	DWORD procId{};
	HANDLE hProc = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

	if (hProc != INVALID_HANDLE_VALUE) {
		PROCESSENTRY32 procEntry;
		procEntry.dwSize = sizeof(procEntry);

		if (Process32First(hProc, &procEntry)) {
			do {
				if (!_wcsicmp(procEntry.szExeFile, procName)) {
					procId = procEntry.th32ProcessID;
					break;
				}
			} while (Process32Next(hProc, &procEntry));
		}
	}

	CloseHandle(hProc);
	return procId;
}



MODULEENTRY32 getModuleEntry(DWORD procId, const wchar_t* modName) {
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, procId);
	MODULEENTRY32 modEntry{};

	if (hSnap != INVALID_HANDLE_VALUE) {
		modEntry.dwSize = sizeof(modEntry);

		if (Module32First(hSnap, &modEntry)) {
			do {
				if (!_wcsicmp(modEntry.szModule, modName)) {
					break;
				}
			} while (Module32Next(hSnap, &modEntry));
		}
	}

	CloseHandle(hSnap);
	return modEntry;
}



void buildBadCharTable(const char* pattern, const char* mask, int length, int table[256]) {
	for (int i = 0; i < 256; i++) {
		table[i] = length;
	}

	for (int i = 0; i < length - 1; i++) {
		if (mask[i] != '?') {
			table[(unsigned char)pattern[i]] = length - 1 - i;
		}
	}
}



char* matchPatternBMH(char* pattern, char* mask, char* begin, intptr_t size) {
	intptr_t patternLength = strlen(mask);
	int badCharTable[256];

	buildBadCharTable(pattern, mask, patternLength, badCharTable);

	intptr_t i = 0;
	intptr_t totalLoops = 0;

	while (i <= size - patternLength) {
		int j = patternLength - 1;
		totalLoops += 1;

		while (j >= 0 && (mask[j] == '?' || pattern[j] == *(char*)((intptr_t)begin + i + j))) {
			j--;
		}

		if (j < 0) {
			return begin + i;
		}

		unsigned char badChar = *(unsigned char*)((intptr_t)begin + i + patternLength - 1);
		i += badCharTable[badChar];
	}

	return nullptr;
}



char* matchPattern(char* pattern, char* mask, char* begin, intptr_t size) {
	intptr_t patternLength = strlen(mask);

	for (intptr_t i = 0; i <= size - patternLength; i++) {
		bool match = true;
		for (int j = 0; j < patternLength; j++) {
			if (mask[j] != '?' && pattern[j] != *(char*)((intptr_t)begin + i + j)) {
				match = false;
				break;
			}
		}
		if (match) {
			return (begin + i);
		}
	}
	return nullptr;
}



char* externalScan(char* pattern, char* mask, char* begin, intptr_t size, HANDLE hProc) {
	char* match{ nullptr };
	size_t bytesRead;
	DWORD oldProtect;
	char* buffer{ nullptr };
	MEMORY_BASIC_INFORMATION mbi;
	mbi.RegionSize = 0x1000;

	VirtualQueryEx(hProc, (LPCVOID)begin, &mbi, sizeof(mbi));

	for (char* curr = begin; curr < begin + size; curr += mbi.RegionSize) {
		if (!VirtualQueryEx(hProc, curr, &mbi, sizeof(mbi))) continue;
		if (mbi.State != MEM_COMMIT || mbi.Protect == PAGE_NOACCESS || mbi.Protect == PAGE_GUARD) continue;

		delete[] buffer;
		buffer = new char[mbi.RegionSize];

		/*if (VirtualProtectEx(hProc, mbi.BaseAddress, mbi.RegionSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			if (!ReadProcessMemory(hProc, mbi.BaseAddress, buffer, mbi.RegionSize, &bytesRead)) {
				continue;
			}
			VirtualProtectEx(hProc, mbi.BaseAddress, mbi.RegionSize, oldProtect, &oldProtect);

			char* internalAddr = matchPattern(pattern, mask, buffer, (intptr_t)bytesRead);

			if (internalAddr != nullptr) {
				match = curr + (internalAddr - buffer);
				break;
			}
		}
		*/
		if (ReadProcessMemory(hProc, mbi.BaseAddress, buffer, mbi.RegionSize, &bytesRead)) {
			//char* internalAddr = matchPattern(pattern, mask, buffer, (intptr_t)bytesRead); # Original function to do naive scanning
			char* internalAddr = matchPatternBMH(pattern, mask, buffer, (intptr_t)bytesRead);

			if (internalAddr != nullptr) {
				match = (char*)mbi.BaseAddress + (internalAddr - buffer);
				break;
			}
		}
	}
	delete[] buffer;
	return match;
}



char* externalModuleScan(char* pattern, char* mask, MODULEENTRY32& modEntry, HANDLE hProc) {
	return externalScan(pattern, mask, (char*)modEntry.modBaseAddr, modEntry.modBaseSize, hProc);
}



int main() {
	DWORD procId = getProcId(L"DyingLightGame.exe");
	HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, procId);

	MODULEENTRY32 modEntry = getModuleEntry(procId, L"gamedll_x64_rwdi.dll");

	char pattern[100] = "\xF3\x0F\x11\x83\x64\x09\x00\x00\x44\x0F\x28\x44\x24\x00";
	char mask[100] = "xxxxxxxxxxx?";
	
	char* instructionAddress = externalModuleScan(pattern, mask, modEntry, hProc);
	std::cout << "Health Regen Instruction Address: " << (void*)instructionAddress << std::endl;
	CloseHandle(hProc);
	return 0;
}
#define NOMINMAX
#include <iostream>
#include <Windows.h>
#include <fstream>
#include <vector>
#include <psapi.h>
#include <chrono>
#include <thread>
#include <unordered_set>

PROCESS_INFORMATION CreateSuspendedProcessChecked(std::string path)
{
    std::cout << "\nCreating " << path << " as a memory integrity protected process" << std::endl;
    STARTUPINFOA si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    CreateProcessA(path.c_str(), NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    if (pi.hProcess == INVALID_HANDLE_VALUE)
    {
        std::cout << "Failed to create process/get handle" << std::endl;
        exit(1);
    }
    BOOL debugged;
    CheckRemoteDebuggerPresent(pi.hProcess, &debugged);
    if (debugged)
    {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        exit(1);
    }
    ResumeThread(pi.hThread);
    return pi;
}

int main(int argc, char* argv[])
{
    if (argc < 2)
    {
        std::cout << "Expected an argument" << std::endl;
        return 1;
    }

    std::string path = argv[1];
    std::cout << "Path to integrity check: " << path << std::endl;

    std::ifstream file(path, std::ios::binary);
    std::vector<char> buffer((std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());

    auto dos = (IMAGE_DOS_HEADER*)buffer.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        std::cout << "The path does not contain a valid PE executable" << std::endl;
        return 1;
    }

    auto nt = (IMAGE_NT_HEADERS*)(buffer.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
    {
        std::cout << "Invalid Nt signature" << std::endl;
        return 1;
    }

    char* textData = nullptr;
    DWORD size = 0;
    IMAGE_SECTION_HEADER* textSection = nullptr;

    auto section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, section++)
    {
        if (std::strncmp((char*)section->Name, ".text", 5) == 0)
        {
            std::cout << ".text section found" << std::endl;
            textSection = section;
            size = section->SizeOfRawData;
            textData = buffer.data() + section->PointerToRawData;

            std::cout << "Size: " << size << std::endl;
            for (int j = 0; j < 16 && j < (int)size; j++)
                printf("%02X", (unsigned char)textData[j]);
            std::cout << std::endl;
            break;
        }
    }

    if (!textSection)
    {
        std::cout << "No .text section found on disk" << std::endl;
        return 1;
    }

    PROCESS_INFORMATION pi1 = CreateSuspendedProcessChecked(path);
    std::this_thread::sleep_for(std::chrono::seconds(5));

    HMODULE hModule;
    DWORD needed;
    if (!EnumProcessModules(pi1.hProcess, &hModule, sizeof(hModule), &needed))
    {
        std::cout << "EnumProcessModules Failed! " << GetLastError() << std::endl;
        return 1;
    }

    BYTE* baseAdress = (BYTE*)hModule;

    IMAGE_DOS_HEADER dosHeader;
    ReadProcessMemory(pi1.hProcess, baseAdress, &dosHeader, sizeof(dosHeader), NULL);

    IMAGE_NT_HEADERS ntHeader;
    ReadProcessMemory(pi1.hProcess, baseAdress + dosHeader.e_lfanew, &ntHeader, sizeof(ntHeader), NULL);

    std::vector<char> memText;

    for (int i = 0; i < ntHeader.FileHeader.NumberOfSections; i++)
    {
        IMAGE_SECTION_HEADER sec;
        ReadProcessMemory(
            pi1.hProcess,
            baseAdress + dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS) + i * sizeof(IMAGE_SECTION_HEADER),
            &sec, sizeof(sec), NULL
        );

        if (strncmp((char*)sec.Name, ".text", 5) == 0)
        {
            std::cout << "Found .text section in memory" << std::endl;
            memText.resize(sec.Misc.VirtualSize);
            ReadProcessMemory(pi1.hProcess, baseAdress + sec.VirtualAddress, memText.data(), sec.Misc.VirtualSize, NULL);
            break;
        }
    }

    if (memText.empty())
    {
        std::cout << "No .text section found in memory" << std::endl;
        return 1;
    }

    auto dataDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    DWORD relocRVA = dataDir.VirtualAddress;
    DWORD relocSize = dataDir.Size;

    ULONGLONG preferredBase = nt->OptionalHeader.ImageBase;
    ULONGLONG actualBase = (ULONGLONG)baseAdress;
    ULONGLONG delta = actualBase - preferredBase;

    std::unordered_set<DWORD> relocOffsets;

    if (relocRVA && relocSize)
    {
        
        DWORD relocFileOffset = 0;
        auto scanSection = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, scanSection++)
        {
            if (relocRVA >= scanSection->VirtualAddress &&
                relocRVA < scanSection->VirtualAddress + scanSection->SizeOfRawData)
            {
                relocFileOffset = (relocRVA - scanSection->VirtualAddress) + scanSection->PointerToRawData;
                std::cout << "Reloc section: " << (char*)scanSection->Name
                    << " FileOffset: 0x" << std::hex << relocFileOffset << std::dec << std::endl;
                break;
            }
        }

        if (relocFileOffset == 0)
        {
            std::cout << "Could not find .reloc section, skipping relocation filtering" << std::endl;
            relocRVA = 0;
        }

        if (relocRVA)
        {
            DWORD pos = 0;
            while (pos < relocSize)
            {
                
                if (relocFileOffset + pos + sizeof(IMAGE_BASE_RELOCATION) > buffer.size())
                {
                    std::cout << "Reloc block out of buffer bounds, stopping" << std::endl;
                    break;
                }

                auto block = (IMAGE_BASE_RELOCATION*)(buffer.data() + relocFileOffset + pos);
                DWORD blockRVA = block->VirtualAddress;
                DWORD blockSize = block->SizeOfBlock;

                if (blockSize == 0) break;

                
                if (relocFileOffset + pos + blockSize > buffer.size())
                {
                    std::cout << "Reloc entries out of buffer bounds, stopping" << std::endl;
                    break;
                }

                WORD* entries = (WORD*)((BYTE*)block + sizeof(IMAGE_BASE_RELOCATION));
                int entryCount = (blockSize - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);

                for (int e = 0; e < entryCount; e++)
                {
                    int type = entries[e] >> 12;
                    int offset = entries[e] & 0x0FFF;

                    if (type == IMAGE_REL_BASED_DIR64 || type == IMAGE_REL_BASED_HIGHLOW)
                    {
                        DWORD targetRVA = blockRVA + offset;
                        if (targetRVA >= textSection->VirtualAddress &&
                            targetRVA < textSection->VirtualAddress + textSection->Misc.VirtualSize)
                        {
                            relocOffsets.insert(targetRVA - textSection->VirtualAddress);
                        }
                    }
                }
                pos += blockSize;
            }
        }
    }

    std::cout << "Relocation offsets found in .text: " << relocOffsets.size() << std::endl;

    DWORD compareSize = std::min(size, (DWORD)memText.size());
    std::vector<DWORD> tamperedOffsets;

    std::cout << "Comparing " << compareSize << " bytes..." << std::endl;

    for (DWORD b = 0; b < compareSize; b++)
    {
        if (relocOffsets.count(b)) { b += 7; continue; }

        if ((unsigned char)textData[b] != (unsigned char)memText[b])
            tamperedOffsets.push_back(b);
    }

    if (tamperedOffsets.empty())
    {
        std::cout << "[OK] .text section integrity was verified" << std::endl;
    }
    else
    {
        std::cout << "[TAMPERED] " << tamperedOffsets.size() << " differing bytes:" << std::endl;
        for (DWORD off : tamperedOffsets)
            printf("  Offset 0x%08X  disk=%02X  mem=%02X\n", off,
                (unsigned char)textData[off], (unsigned char)memText[off]);
        TerminateProcess(pi1.hProcess, 0);
    }

    CloseHandle(pi1.hProcess);
    CloseHandle(pi1.hThread);
    return 0;
}
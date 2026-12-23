#pragma once
#include <Windows.h>

// Open the same resident local file with a separate cursor and no recall.
// Requires data, attributes and synchronization rights on the supplied handle.
// The caller owns the result on success. Failure returns INVALID_HANDLE_VALUE.
HANDLE ReopenResidentReadFile(HANDLE file);

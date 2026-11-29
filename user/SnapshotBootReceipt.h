#pragma once
#include <string>
#include <string_view>

// Callers include their schema domain in the bounded statement. Windows checks
// the same user and installation; another process in that context can issue one.
std::wstring ProtectLocalStatement(const std::string& statement);
bool VerifyLocalStatement(const std::string& statement, std::wstring_view protection);

// The original JSON starts with "{\n". An optional first member binds the
// exact source text to Windows protection for this user and installation.
bool AttachSnapshotBootReceipt(std::wstring& json);
bool VerifySnapshotBootReceipt(const std::wstring& json);

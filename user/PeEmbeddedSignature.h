#pragma once

#include <string>

class SchemaArtifact;
namespace executable_image { struct DiskPeMetadata; }

namespace pe_signature
{
    struct Evidence
    {
        std::wstring json;
        bool verified = false;
    };

    Evidence Read(const SchemaArtifact& file, const executable_image::DiskPeMetadata& pe);
    Evidence ReadCatalog(const SchemaArtifact& image, const SchemaArtifact& catalog);
}

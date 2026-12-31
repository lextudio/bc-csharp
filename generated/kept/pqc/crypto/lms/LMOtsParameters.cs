using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.IO;

using NistOids = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LMOtsParameters
    {

        private static Dictionary<int, LMOtsParameters> ParametersByID = new Dictionary<int, LMOtsParameters>
        {
            { sha256_n32_w1.ID, sha256_n32_w1 },
            { sha256_n32_w2.ID, sha256_n32_w2 },
            { sha256_n32_w4.ID, sha256_n32_w4 },
            { sha256_n32_w8.ID, sha256_n32_w8 },

            { sha256_n24_w1.ID, sha256_n24_w1 },
            { sha256_n24_w2.ID, sha256_n24_w2 },
            { sha256_n24_w4.ID, sha256_n24_w4 },
            { sha256_n24_w8.ID, sha256_n24_w8 },

            { shake256_n32_w1.ID, shake256_n32_w1 },
            { shake256_n32_w2.ID, shake256_n32_w2 },
            { shake256_n32_w4.ID, shake256_n32_w4 },
            { shake256_n32_w8.ID, shake256_n32_w8 },

            { shake256_n24_w1.ID, shake256_n24_w1 },
            { shake256_n24_w2.ID, shake256_n24_w2 },
            { shake256_n24_w4.ID, shake256_n24_w4 },
            { shake256_n24_w8.ID, shake256_n24_w8 },
        };

        /// <summary>Get a parameter set by its identifier.</summary>
        /// <param name="id">The identifier.</param>
        /// <returns>The parameter set, or null if the identifier is not known.</returns>
        public static LMOtsParameters GetParametersByID(int id) =>
            CollectionUtilities.GetValueOrNull(ParametersByID, id);

        internal static LMOtsParameters ParseByID(BinaryReader binaryReader)
        {
            int id = BinaryReaders.ReadInt32BigEndian(binaryReader);
            if (!ParametersByID.TryGetValue(id, out var parameters))
                throw new IOException($"unknown LM-OTS type code: {id}");
            return parameters;
        }

        /// <summary>Gets the ID.</summary>
        public int ID => type;
    }
}

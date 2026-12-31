using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.IO;

using NistOids = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LMSigParameters
    {

        private static Dictionary<int, LMSigParameters> ParametersByID = new Dictionary<int, LMSigParameters>
        {
            { lms_sha256_n32_h5.ID, lms_sha256_n32_h5 },
            { lms_sha256_n32_h10.ID, lms_sha256_n32_h10 },
            { lms_sha256_n32_h15.ID, lms_sha256_n32_h15 },
            { lms_sha256_n32_h20.ID, lms_sha256_n32_h20 },
            { lms_sha256_n32_h25.ID, lms_sha256_n32_h25 },

            { lms_sha256_n24_h5.ID, lms_sha256_n24_h5 },
            { lms_sha256_n24_h10.ID, lms_sha256_n24_h10 },
            { lms_sha256_n24_h15.ID, lms_sha256_n24_h15 },
            { lms_sha256_n24_h20.ID, lms_sha256_n24_h20 },
            { lms_sha256_n24_h25.ID, lms_sha256_n24_h25 },

            { lms_shake256_n32_h5.ID, lms_shake256_n32_h5 },
            { lms_shake256_n32_h10.ID, lms_shake256_n32_h10 },
            { lms_shake256_n32_h15.ID, lms_shake256_n32_h15 },
            { lms_shake256_n32_h20.ID, lms_shake256_n32_h20 },
            { lms_shake256_n32_h25.ID, lms_shake256_n32_h25 },

            { lms_shake256_n24_h5.ID, lms_shake256_n24_h5 },
            { lms_shake256_n24_h10.ID, lms_shake256_n24_h10 },
            { lms_shake256_n24_h15.ID, lms_shake256_n24_h15 },
            { lms_shake256_n24_h20.ID, lms_shake256_n24_h20 },
            { lms_shake256_n24_h25.ID, lms_shake256_n24_h25 },
        };

        /// <summary>Get a parameter set by its identifier.</summary>
        /// <param name="id">The identifier.</param>
        /// <returns>The parameter set, or null if the identifier is not known.</returns>
        public static LMSigParameters GetParametersByID(int id) =>
            CollectionUtilities.GetValueOrNull(ParametersByID, id);

        internal static LMSigParameters ParseByID(BinaryReader binaryReader)
        {
            int id = BinaryReaders.ReadInt32BigEndian(binaryReader);
            if (!ParametersByID.TryGetValue(id, out var parameters))
                throw new IOException($"unknown LMS type code: {id}");
            return parameters;
        }

        /// <summary>Gets the ID.</summary>
        public int ID => type;
    }
}

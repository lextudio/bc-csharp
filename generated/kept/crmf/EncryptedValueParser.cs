using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Crmf
{
    /// <summary>Parser for EncryptedValue structures.</summary>
    public class EncryptedValueParser
    {
        private readonly EncryptedValue m_value;
        private readonly IEncryptedValuePadder m_padder;

        /// <summary>Basic constructor - create a parser to read the passed in value.</summary>
        /// <param name="value">The value to be parsed.</param>
        public EncryptedValueParser(EncryptedValue value)
            : this(value, null)
        {
        }

        /// <summary>
        /// Create a parser to read the passed in value, assuming the padder was applied to the data prior to
        /// encryption.
        /// </summary>
        /// <param name="value">The value to be parsed.</param>
        /// <param name="padder">The padder to be used to remove padding from the decrypted value.</param>
        public EncryptedValueParser(EncryptedValue value, IEncryptedValuePadder padder)
        {
            m_value = value;
            m_padder = padder;
        }

        /// <summary>Gets the algorithm the encrypted value is intended for, or null if not specified.</summary>
        public virtual AlgorithmIdentifier IntendedAlg => m_value.IntendedAlg;

        // TODO[crmf]

        private byte[] UnpadData(byte[] data) => m_padder?.GetUnpaddedData(data) ?? data;
    }
}

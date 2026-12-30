using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1Encodable
    {
        /// <summary>The <c>Ber</c> constant, with the value <c>BER</c>.</summary>
        public const string Ber = "BER";
        /// <summary>The <c>Der</c> constant, with the value <c>DER</c>.</summary>
        public const string Der = "DER";
        /// <summary>The <c>DL</c> constant, with the value <c>DL</c>.</summary>
        public const string DL = "DL";

        /// <summary>Return the DER encoding of the object, null if the DER encoding can not be made.</summary>
        /// <returns>a DER byte array, null otherwise.</returns>
        public byte[] GetDerEncoded()
        {
            try
            {
                return GetEncoded(Der);
            }
            catch (IOException)
            {
                return null;
            }
        }
    }
}

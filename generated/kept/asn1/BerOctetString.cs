using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class BerOctetString
    {

        /// <summary>Create a BER octet string by concatenating the octet strings in a sequence.</summary>
        /// <param name="seq">The sequence of octet strings.</param>
        /// <returns>The new octet string.</returns>
        public static BerOctetString FromSequence(Asn1Sequence seq) => new BerOctetString(seq.MapElements(GetInstance));
    }
}

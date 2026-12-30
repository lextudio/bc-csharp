using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AltSignatureValue
    {

        /// <summary>Return an <see cref="AltSignatureValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AltSignatureValue"/>.</returns>
        public static AltSignatureValue GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AltSignatureValue(DerBitString.GetTagged(taggedObject, declaredExplicit));
    }
}

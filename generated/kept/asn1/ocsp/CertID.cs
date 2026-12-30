using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class CertID
    {

        /// <summary>Return an <see cref="CertID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertID"/>.</returns>
        public static CertID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

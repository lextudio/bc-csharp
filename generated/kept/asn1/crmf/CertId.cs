using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertId
    {

        /// <summary>Return an <see cref="CertId"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertId"/>.</returns>
        public static CertId GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertId(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

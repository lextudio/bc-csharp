using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class RevokedInfo
    {

        /// <summary>Return an <see cref="RevokedInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevokedInfo"/>.</returns>
        public static RevokedInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevokedInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

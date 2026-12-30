using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class SubjectAltPublicKeyInfo
    {

        /// <summary>Return an <see cref="SubjectAltPublicKeyInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SubjectAltPublicKeyInfo"/>.</returns>
        public static SubjectAltPublicKeyInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SubjectAltPublicKeyInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

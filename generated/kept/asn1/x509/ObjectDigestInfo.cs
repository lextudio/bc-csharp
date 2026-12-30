using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class ObjectDigestInfo
    {

        /// <summary>Return an <see cref="ObjectDigestInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ObjectDigestInfo"/>.</returns>
        public static ObjectDigestInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ObjectDigestInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

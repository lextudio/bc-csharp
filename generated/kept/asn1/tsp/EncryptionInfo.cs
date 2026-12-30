using System;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class EncryptionInfo
    {

        /// <summary>Return an <see cref="EncryptionInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptionInfo"/>.</returns>
        public static EncryptionInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncryptionInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

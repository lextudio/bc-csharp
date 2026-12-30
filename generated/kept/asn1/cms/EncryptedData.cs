using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class EncryptedData
    {

        /// <summary>Return an <see cref="EncryptedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptedData"/>.</returns>
        public static EncryptedData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncryptedData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="EncryptedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptedData"/>.</returns>
        public static EncryptedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncryptedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

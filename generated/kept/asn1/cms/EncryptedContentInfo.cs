using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class EncryptedContentInfo
    {

        /// <summary>Return an <see cref="EncryptedContentInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptedContentInfo"/>.</returns>
        public static EncryptedContentInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new EncryptedContentInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="EncryptedContentInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptedContentInfo"/>.</returns>
        public static EncryptedContentInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new EncryptedContentInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}

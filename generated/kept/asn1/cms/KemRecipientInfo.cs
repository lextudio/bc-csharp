using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class KemRecipientInfo
    {

        /// <summary>Return an <see cref="KemRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KemRecipientInfo"/>.</returns>
        public static KemRecipientInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new KemRecipientInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="KemRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KemRecipientInfo"/>.</returns>
        public static KemRecipientInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new KemRecipientInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static readonly DerInteger V1 = DerInteger.Zero;

        private static DerInteger ValidateKekLength(DerInteger kekLength)
        {
            if (!kekLength.TryGetIntValueExact(out int kekLengthValue))
                throw new ArgumentException("Invalid 'kekLength' (outside Int32 range)");

            if (kekLengthValue < 1 || kekLengthValue > 65535)
                throw new ArgumentException("Invalid 'kekLength': " + kekLengthValue);

            return kekLength;
        }
    }
}

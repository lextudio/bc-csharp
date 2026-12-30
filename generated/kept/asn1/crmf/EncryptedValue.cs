using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class EncryptedValue
    {

        /// <summary>Return an <see cref="EncryptedValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptedValue"/>.</returns>
        public static EncryptedValue GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncryptedValue(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="EncryptedValue"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="EncryptedValue"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static EncryptedValue GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is EncryptedValue encryptedValue)
                return encryptedValue;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new EncryptedValue(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="EncryptedValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EncryptedValue"/>.</returns>
        public static EncryptedValue GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EncryptedValue(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

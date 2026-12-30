using System;

using Org.BouncyCastle.Math.EC;

namespace Org.BouncyCastle.Asn1.UA
{
    partial class Dstu4145PublicKey
    {

        /// <summary>Return an <see cref="Dstu4145PublicKey"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Dstu4145PublicKey"/>.</returns>
        public static Dstu4145PublicKey GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Dstu4145PublicKey(Asn1OctetString.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Dstu4145PublicKey"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="Dstu4145PublicKey"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Dstu4145PublicKey GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Dstu4145PublicKey dstu4145PublicKey)
                return dstu4145PublicKey;

            Asn1OctetString asn1OctetString = Asn1OctetString.GetOptional(element);
            if (asn1OctetString != null)
                return new Dstu4145PublicKey(asn1OctetString);

            return null;
        }

        /// <summary>Return an <see cref="Dstu4145PublicKey"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Dstu4145PublicKey"/>.</returns>
        public static Dstu4145PublicKey GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Dstu4145PublicKey(Asn1OctetString.GetTagged(taggedObject, declaredExplicit));
    }
}

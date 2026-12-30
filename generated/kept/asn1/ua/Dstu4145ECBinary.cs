using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.Field;

namespace Org.BouncyCastle.Asn1.UA
{
    partial class Dstu4145ECBinary
    {
        private static DerInteger DefaultVersion = DerInteger.Zero;

        /// <summary>Return an <see cref="Dstu4145ECBinary"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Dstu4145ECBinary"/>.</returns>
        public static Dstu4145ECBinary GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Dstu4145ECBinary(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Dstu4145ECBinary"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="Dstu4145ECBinary"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Dstu4145ECBinary GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Dstu4145ECBinary dstu4145ECBinary)
                return dstu4145ECBinary;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new Dstu4145ECBinary(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="Dstu4145ECBinary"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Dstu4145ECBinary"/>.</returns>
        public static Dstu4145ECBinary GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Dstu4145ECBinary(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the BP.</summary>
        public Asn1OctetString BP => bp;
    }
}

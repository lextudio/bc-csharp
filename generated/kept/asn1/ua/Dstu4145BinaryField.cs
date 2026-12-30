using System;

namespace Org.BouncyCastle.Asn1.UA
{
    partial class Dstu4145BinaryField
    {

        /// <summary>Return an <see cref="Dstu4145BinaryField"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Dstu4145BinaryField"/>.</returns>
        public static Dstu4145BinaryField GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Dstu4145BinaryField(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Dstu4145BinaryField"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="Dstu4145BinaryField"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Dstu4145BinaryField GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Dstu4145BinaryField dstu4145BinaryField)
                return dstu4145BinaryField;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new Dstu4145BinaryField(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="Dstu4145BinaryField"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Dstu4145BinaryField"/>.</returns>
        public static Dstu4145BinaryField GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Dstu4145BinaryField(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the k.</summary>
        public int K => k;

        /// <summary>Gets the j.</summary>
        public int J => j;

        /// <summary>Gets the l.</summary>
        public int L => l;
    }
}

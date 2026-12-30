using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class OtherKeyAttribute
    {

        /// <summary>Return an <see cref="OtherKeyAttribute"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherKeyAttribute"/>.</returns>
        public static OtherKeyAttribute GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new OtherKeyAttribute(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="OtherKeyAttribute"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="OtherKeyAttribute"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static OtherKeyAttribute GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is OtherKeyAttribute otherKeyAttribute)
                return otherKeyAttribute;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new OtherKeyAttribute(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="OtherKeyAttribute"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherKeyAttribute"/>.</returns>
        public static OtherKeyAttribute GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new OtherKeyAttribute(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}

using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class DisplayText
    {

        /// <summary>Return an <see cref="DisplayText"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="DisplayText"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DisplayText GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DisplayText displayText)
                return displayText;

            var innerObject = GetOptionalInnerObject(element);
            if (innerObject != null)
                return new DisplayText(innerObject);

            return null;
        }

        /// <summary>Return an <see cref="DisplayText"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DisplayText"/>.</returns>
        public static DisplayText GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        private static DerStringBase GetOptionalInnerObject(Asn1Encodable element)
        {
            return DerIA5String.GetOptional(element)
                ?? DerVisibleString.GetOptional(element)
                ?? DerBmpString.GetOptional(element)
                ?? DerUtf8String.GetOptional(element)
                ?? (DerStringBase)null;
        }
    }
}

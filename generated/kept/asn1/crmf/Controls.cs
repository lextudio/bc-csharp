using System;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class Controls
    {

        /// <summary>Return an <see cref="Controls"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Controls"/>.</returns>
        public static Controls GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Controls(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Controls"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Controls"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Controls GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Controls controls)
                return controls;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new Controls(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="Controls"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Controls"/>.</returns>
        public static Controls GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Controls(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

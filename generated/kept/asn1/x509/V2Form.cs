using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class V2Form
    {

        /// <summary>Return an <see cref="V2Form"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="V2Form"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static V2Form GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is V2Form v2Form)
                return v2Form;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new V2Form(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="V2Form"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="V2Form"/>.</returns>
        public static V2Form GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new V2Form(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}

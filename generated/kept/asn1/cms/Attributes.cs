using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class Attributes
    {

        /// <summary>Return an <see cref="Attributes"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Attributes"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Attributes GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Attributes attributes)
                return attributes;

            Asn1Set asn1Set = Asn1Set.GetOptional(element);
            if (asn1Set != null)
                return new Attributes(asn1Set);

            return null;
        }

        /// <summary>Gets the attribute set.</summary>
        public Asn1Set AttributeSet => attributes;
    }
}

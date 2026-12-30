using System;
using System.Collections.Generic;

using Org.BouncyCastle.Bcpg.Attr;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpUserAttributeSubpacketVectorGenerator
    {

        /// <summary>Set an image attribute.</summary>
        /// <param name="imageType">The image format.</param>
        /// <param name="imageData">The image data.</param>
        public virtual void SetImageAttribute(ImageAttrib.Format imageType, byte[] imageData)
        {
            if (imageData == null)
                throw new ArgumentException("attempt to set null image", "imageData");

            list.Add(new ImageAttrib(imageType, imageData));
        }
    }
}

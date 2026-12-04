#!/bin/bash

set -e

API=LowLevelAPI0
echo "Regenerating $API"
rm -rf $API || :
cp -r LowLevelAPI1 $API
files=`find ./$API -type f`
for file in $files; do
	echo "  Processing $file"
	sed -i -e 's/Code in this file is maintained manually/Code in this file is generated automatically/' $file
	sed -i -e 's/LowLevelAPI1/'"$API"'/g' $file
	sed -i -e 's/Settings.InitArgs1/Settings.InitArgs0/' $file
done
sed -i -e 's/(Platform.NativeULongSize != 4 || Platform.StructPackingSize != 1)/(Platform.NativeULongSize != 4 || Platform.StructPackingSize != 0)/' ./$API/Helpers.cs

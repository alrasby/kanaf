package com.kanaf.alrasby

import android.net.Uri
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.kanaf.alrasby.engine.DeviceStorageReview
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible

@Composable
internal fun StorageReview(arabic: Boolean, busy: Boolean) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var active by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<DeviceStorageReview.Report?>(null) }
    var marked by remember { mutableStateOf(emptySet<Uri>()) }
    var confirm by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<KanafMessage?>(null) }
    fun tr(ar: String, en: String) = if (arabic) ar else en
    fun size(bytes: Long) = Formatter.formatFileSize(context, bytes)

    fun inspect(tree: Uri?, files: List<Uri>, duplicates: Boolean = false) {
        if (active || (tree == null && files.isEmpty())) return
        active = true
        report = null
        marked = emptySet()
        message = null
        scope.launch {
            try {
                report = runInterruptible(Dispatchers.IO) { DeviceStorageReview.inspect(context, tree, files, duplicates) }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                message = KanafMessage("تعذّرت قراءة الملفات المحددة.", "Unable to read the selected files.")
            } finally {
                active = false
            }
        }
    }
    val folderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        if (tree != null) inspect(tree, emptyList())
    }
    val filesPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { files ->
        inspect(null, files)
    }
    val duplicatePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        if (tree != null) inspect(tree, emptyList(), duplicates = true)
    }
    val groups = report?.duplicates.orEmpty()
    val removable = report?.candidates.orEmpty() + groups.flatMap { it.copies }
    val selected = removable.filter { it.uri in marked && it.canDelete }
    val selectedBytes = selected.sumOf { it.bytes }

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(tr("مراجعة ملفات الجهاز", "Review device files"), style = MaterialTheme.typography.titleMedium)
        Text(tr("اختر مجلدًا أو ملفات من التنزيلات. يعرض كنف الملفات المؤقتة القديمة والتنزيلات غير المكتملة والملفات الكبيرة.",
            "Choose a folder or files from Downloads. Kanaf lists old temporary files, unfinished downloads, and large files."),
            style = MaterialTheme.typography.kanafDescription)
        Button(onClick = { folderPicker.launch(null) }, enabled = !busy && !active,
            modifier = Modifier.fillMaxWidth().testTag("review_device_folder")) {
            Text(tr("اختر مجلدًا للمراجعة", "Choose a folder to review"))
        }
        OutlinedButton(onClick = { filesPicker.launch(arrayOf("*/*")) }, enabled = !busy && !active,
            modifier = Modifier.fillMaxWidth().testTag("review_download_files")) {
            Text(tr("اختر ملفات من التنزيلات", "Choose files from Downloads"))
        }
        OutlinedButton(onClick = { duplicatePicker.launch(null) }, enabled = !busy && !active,
            modifier = Modifier.fillMaxWidth().testTag("find_duplicate_files")) {
            Text(tr("البحث عن النسخ المتطابقة في مجلد", "Find exact duplicates in a folder"))
        }
        if (active) LinearProgressIndicator(Modifier.fillMaxWidth())
        report?.let { result ->
            val shown = if (result.duplicateReview) result.duplicates.size else result.candidates.size
            Text(if (result.duplicateReview) tr(
                "مجموعات متطابقة: $shown · عناصر المجلد التي روجعت: ${result.reviewed}",
                "Duplicate groups: $shown · Folder items reviewed: ${result.reviewed}")
                else tr("العناصر التي روجعت ${result.reviewed} · المعروض $shown",
                    "Items reviewed ${result.reviewed} · Shown $shown"))
            if (result.limited) Text(tr("هذه نتيجة جزئية. اختر مجلدًا أصغر لمراجعة المزيد.",
                "Partial review. Select a smaller folder to inspect more items."),
                style = MaterialTheme.typography.bodySmall)
            if (result.duplicateReview) Text(tr(
                "المطابقة ببصمة المحتوى للملفات حتى 128 ميبيبايت. يحجز كنف نسخة واحدة في كل مجموعة.",
                "Content hashes compare files up to 128 MiB. Kanaf reserves one copy in each group."),
                style = MaterialTheme.typography.bodySmall)
            if (shown == 0) Text(tr("لا توجد ملفات مطابقة في العناصر التي روجعت.",
                "No matching files in the items reviewed."), style = MaterialTheme.typography.bodySmall)
            result.candidates.forEach { entry ->
                key(entry.uri) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = entry.uri in marked, enabled = entry.canDelete && !busy && !active,
                            onCheckedChange = { checked ->
                                marked = if (checked) marked + entry.uri else marked - entry.uri
                            })
                        Column(Modifier.weight(1f)) {
                            Text(entry.name.take(180), style = MaterialTheme.typography.bodyMedium,
                                maxLines = 2, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                            val label = when (entry.category) {
                                DeviceStorageReview.Category.TEMPORARY -> tr("ملف مؤقت قديم", "Old temporary file")
                                DeviceStorageReview.Category.UNFINISHED_DOWNLOAD -> tr("تنزيل غير مكتمل وقديم", "Old unfinished download")
                                DeviceStorageReview.Category.LARGE -> tr("ملف كبير · راجعه قبل الحذف", "Large file · Review before deleting")
                                DeviceStorageReview.Category.DUPLICATE -> tr("نسخة مطابقة", "Exact copy")
                            }
                            Text("$label · ${size(entry.bytes)}", style = MaterialTheme.typography.bodySmall)
                            if (!entry.canDelete) Text(tr("المراجعة فقط", "Review only"), style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }
        groups.forEach { group ->
            HorizontalDivider()
            Text(tr("النسخة المحفوظة · ${group.keep.name.take(180)}",
                "Keep · ${group.keep.name.take(180)}"),
                style = MaterialTheme.typography.bodyMedium, maxLines = 2,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
            group.copies.forEach { entry ->
                key(entry.uri) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = entry.uri in marked, enabled = entry.canDelete && !busy && !active,
                            onCheckedChange = { checked ->
                                marked = if (checked) marked + entry.uri else marked - entry.uri
                            })
                        Column(Modifier.weight(1f)) {
                            Text(entry.name.take(180), maxLines = 2,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                            Text(size(entry.bytes), style = MaterialTheme.typography.bodySmall)
                            if (!entry.canDelete) Text(tr("المراجعة فقط", "Review only"),
                                style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }
        if (selected.isNotEmpty()) {
            Button(onClick = { confirm = true }, enabled = !busy && !active,
                modifier = Modifier.fillMaxWidth()) {
                Text(tr("حذف ${selected.size} ملف · ${size(selectedBytes)}",
                    "Delete ${selected.size} files · ${size(selectedBytes)}"))
            }
        }
        message?.let { Text(tr(it.ar, it.en), style = MaterialTheme.typography.bodySmall) }
    }

    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text(tr("حذف الملفات المحددة؟", "Delete selected files?")) },
        text = { Text(tr("سيُطلب حذف ${selected.size} ملف بحجم ${size(selectedBytes)}. راجع اختيارك لأن الحذف قد يكون دائمًا.",
            "Delete ${selected.size} selected files totaling ${size(selectedBytes)}. Review your selection because deletion may be permanent.")) },
        confirmButton = {
            TextButton(enabled = !busy && !active && selected.isNotEmpty(), onClick = {
                confirm = false
                active = true
                scope.launch {
                    try {
                        val outcome = runInterruptible(Dispatchers.IO) {
                            if (groups.isEmpty()) DeviceStorageReview.deleteSelected(context, selected)
                            else DeviceStorageReview.deleteCopies(context, groups, selected.mapTo(hashSetOf()) { it.uri })
                        }
                        val removedUris = outcome.removed.map { it.uri }.toSet()
                        val cleared = size(outcome.removed.sumOf { it.bytes })
                        report = report?.let { previous ->
                            previous.copy(
                                candidates = previous.candidates.filterNot { it.uri in removedUris },
                                duplicates = previous.duplicates.mapNotNull { group ->
                                    val left = group.copies.filterNot { it.uri in removedUris }
                                    group.copy(copies = left).takeIf { left.isNotEmpty() }
                                }
                            )
                        }
                        marked = emptySet()
                        message = KanafMessage(
                            "حُذف ${outcome.removed.size} ملف بحجم $cleared · تعذّر حذف ${outcome.remaining.size}",
                            "Removed ${outcome.removed.size} files totaling $cleared · Could not remove ${outcome.remaining.size}"
                        )
                    } finally {
                        active = false
                    }
                }
            }) { Text(tr("تأكيد الحذف", "Confirm deletion")) }
        },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text(tr("إلغاء", "Cancel")) } })
}

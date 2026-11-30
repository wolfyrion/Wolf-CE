// Wolf CE's in-game overlay: a Vulkan layer that draws a small text box (the
// cheats Wolf CE turned on, the last toggle) into the top left of every frame
// a game presents.
//
// The text comes from a file Wolf CE keeps up to date
// ($XDG_RUNTIME_DIR/wolfce-overlay.txt, or $WOLFCE_OVERLAY_FILE), read again
// when it changes and ignored once it is 30 seconds old, so text left behind
// by a Wolf CE that stopped does not stay on screen. The box is drawn on the
// CPU (platform/overlay_raster.hpp) and copied into the swapchain image just
// before present: the swapchain is created with transfer-destination use
// added, and at present a command buffer on the presenting queue moves the
// image to a transfer layout, copies the box and moves it back, waiting on the
// game's semaphores and signalling the present's. No shaders, no pipeline,
// nothing the game renders is touched outside the box. Without text the layer
// only passes calls along.
#include "platform/overlay_raster.hpp"

#include <vulkan/vk_layer.h>
#include <vulkan/vulkan.h>

#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char* kLayerName = "VK_LAYER_CE_linux_overlay";
constexpr const char* kLayerDescription = "Wolf CE Vulkan overlay layer";
constexpr int kMargin = 16;

using Key = void*;
template <typename T> Key keyOf(T handle) { return *reinterpret_cast<void**>(handle); }

struct InstanceData {
    VkInstance instance = VK_NULL_HANDLE;
    PFN_vkGetInstanceProcAddr gipa = nullptr;
    PFN_vkDestroyInstance DestroyInstance = nullptr;
    PFN_vkGetPhysicalDeviceMemoryProperties GetMemoryProperties = nullptr;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties GetQueueFamilies = nullptr;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR GetSurfaceCapabilities = nullptr;
    PFN_vkEnumerateDeviceExtensionProperties EnumerateDeviceExtensions = nullptr;
};

struct DeviceData {
    VkDevice device = VK_NULL_HANDLE;
    VkPhysicalDevice physical = VK_NULL_HANDLE;
    PFN_vkGetDeviceProcAddr gdpa = nullptr;
    PFN_vkSetDeviceLoaderData setLoaderData = nullptr;
    VkPhysicalDeviceMemoryProperties memory{};
    std::vector<VkQueueFamilyProperties> families;
    std::unordered_map<VkQueue, uint32_t> queueFamily;
    const InstanceData* instance = nullptr;
#define WOLF_DEVICE_FUNCTIONS(X) \
    X(DestroyDevice) X(GetDeviceQueue) X(GetDeviceQueue2) X(CreateSwapchainKHR) X(DestroySwapchainKHR) \
    X(GetSwapchainImagesKHR) X(QueuePresentKHR) X(CreateCommandPool) X(DestroyCommandPool) \
    X(AllocateCommandBuffers) X(BeginCommandBuffer) X(EndCommandBuffer) X(ResetCommandBuffer) \
    X(CmdPipelineBarrier) X(CmdCopyBufferToImage) X(CmdCopyImageToBuffer) X(QueueSubmit) X(CreateBuffer) X(DestroyBuffer) \
    X(GetBufferMemoryRequirements) X(AllocateMemory) X(FreeMemory) X(BindBufferMemory) X(MapMemory) \
    X(UnmapMemory) X(CreateSemaphore) X(DestroySemaphore) X(CreateFence) X(DestroyFence) \
    X(WaitForFences) X(ResetFences) X(DeviceWaitIdle)
#define WOLF_DECLARE(name) PFN_vk##name name = nullptr;
    WOLF_DEVICE_FUNCTIONS(WOLF_DECLARE)
#undef WOLF_DECLARE
};

struct ImageSlot {
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    VkSemaphore done = VK_NULL_HANDLE;
    bool submitted = false;
};

struct SwapchainData {
    DeviceData* device = nullptr;
    VkExtent2D extent{};
    VkFormat format = VK_FORMAT_UNDEFINED;
    ce::overlay::PixelFormat pixels = ce::overlay::PixelFormat::Bgra8;
    bool canDraw = false;
    std::vector<VkImage> images;
    std::vector<ImageSlot> slots;
    uint32_t poolFamily = UINT32_MAX;
    VkCommandPool pool = VK_NULL_HANDLE;
    VkBuffer buffer = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    void* mapped = nullptr;
    VkDeviceSize bufferSize = 0;
    int boxWidth = 0, boxHeight = 0;
    ce::overlay::Placement placement = ce::overlay::Placement::TopCenter;
    int sizeStep = 0;
    std::string drawnText;
    bool loggedDraw = false;
};

std::mutex g_mutex;
std::unordered_map<Key, InstanceData> g_instances;
std::unordered_map<Key, DeviceData> g_devices;
std::unordered_map<VkSwapchainKHR, SwapchainData> g_swapchains;

// ── Diagnostics ($WOLFCE_OVERLAY_LOG) ──

void logLine(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void logLine(const char* fmt, ...) {
    const char* path = std::getenv("WOLFCE_OVERLAY_LOG");
    if (!path || !*path) return;
    FILE* f = std::fopen(path, "a");
    if (!f) return;
    va_list args;
    va_start(args, fmt);
    std::vfprintf(f, fmt, args);
    va_end(args);
    std::fputc('\n', f);
    std::fclose(f);
}

// ── The text ──

struct TextSource {
    std::string path;
    bool resolved = false;
    std::chrono::steady_clock::time_point nextLook{};
    struct timespec mtime{};
    off_t size = -1;
    std::string text;
};
TextSource g_text;

std::string overlayPath() {
    if (const char* p = std::getenv("WOLFCE_OVERLAY_FILE"); p && *p) return p;
    if (const char* run = std::getenv("XDG_RUNTIME_DIR"); run && *run) return std::string(run) + "/wolfce-overlay.txt";
    return {};
}

// The current text, looked at no more than four times a second. Caller holds g_mutex.
const std::string& currentText() {
    const auto now = std::chrono::steady_clock::now();
    if (now < g_text.nextLook) return g_text.text;
    g_text.nextLook = now + std::chrono::milliseconds(250);
    if (!g_text.resolved) { g_text.path = overlayPath(); g_text.resolved = true; }
    struct stat st {};
    if (g_text.path.empty() || ::stat(g_text.path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        g_text.text.clear();
        g_text.size = -1;
        return g_text.text;
    }
    // Wolf CE rewrites the file every few seconds while it runs.
    if (std::time(nullptr) - st.st_mtim.tv_sec > 30) {
        g_text.text.clear();
        return g_text.text;
    }
    if (st.st_mtim.tv_sec == g_text.mtime.tv_sec && st.st_mtim.tv_nsec == g_text.mtime.tv_nsec && st.st_size == g_text.size)
        return g_text.text;
    g_text.mtime = st.st_mtim;
    g_text.size = st.st_size;
    std::ifstream in(g_text.path, std::ios::binary);
    std::string text(4096, '\0');
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    text.resize(static_cast<size_t>(std::max<std::streamsize>(in.gcount(), 0)));
    g_text.text = text;
    return g_text.text;
}

// ── Helpers ──

VkLayerInstanceCreateInfo* instanceLink(const VkInstanceCreateInfo* info) {
    for (auto* c = static_cast<const VkLayerInstanceCreateInfo*>(info->pNext); c;
         c = static_cast<const VkLayerInstanceCreateInfo*>(c->pNext))
        if (c->sType == VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO && c->function == VK_LAYER_LINK_INFO)
            return const_cast<VkLayerInstanceCreateInfo*>(c);
    return nullptr;
}

VkLayerDeviceCreateInfo* deviceChain(const VkDeviceCreateInfo* info, VkLayerFunction function) {
    for (auto* c = static_cast<const VkLayerDeviceCreateInfo*>(info->pNext); c;
         c = static_cast<const VkLayerDeviceCreateInfo*>(c->pNext))
        if (c->sType == VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO && c->function == function)
            return const_cast<VkLayerDeviceCreateInfo*>(c);
    return nullptr;
}

VkLayerProperties layerProperties() {
    VkLayerProperties props{};
    std::strncpy(props.layerName, kLayerName, VK_MAX_EXTENSION_NAME_SIZE - 1);
    props.specVersion = VK_API_VERSION_1_3;
    props.implementationVersion = 2;
    std::strncpy(props.description, kLayerDescription, VK_MAX_DESCRIPTION_SIZE - 1);
    return props;
}

bool pixelFormatOf(VkFormat format, ce::overlay::PixelFormat& out) {
    switch (format) {
    case VK_FORMAT_B8G8R8A8_UNORM: case VK_FORMAT_B8G8R8A8_SRGB: out = ce::overlay::PixelFormat::Bgra8; return true;
    case VK_FORMAT_R8G8B8A8_UNORM: case VK_FORMAT_R8G8B8A8_SRGB: out = ce::overlay::PixelFormat::Rgba8; return true;
    case VK_FORMAT_A2B10G10R10_UNORM_PACK32: out = ce::overlay::PixelFormat::A2b10g10r10; return true;
    case VK_FORMAT_A2R10G10B10_UNORM_PACK32: out = ce::overlay::PixelFormat::A2r10g10b10; return true;
    default: return false;
    }
}

void releaseResources(SwapchainData& sc) {
    DeviceData& d = *sc.device;
    for (auto& slot : sc.slots) {
        if (slot.submitted) d.WaitForFences(d.device, 1, &slot.fence, VK_TRUE, 1000000000ull);
        if (slot.fence) d.DestroyFence(d.device, slot.fence, nullptr);
        if (slot.done) d.DestroySemaphore(d.device, slot.done, nullptr);
    }
    sc.slots.clear();
    if (sc.pool) d.DestroyCommandPool(d.device, sc.pool, nullptr);   // frees its command buffers
    sc.pool = VK_NULL_HANDLE;
    sc.poolFamily = UINT32_MAX;
    if (sc.mapped) d.UnmapMemory(d.device, sc.memory);
    if (sc.buffer) d.DestroyBuffer(d.device, sc.buffer, nullptr);
    if (sc.memory) d.FreeMemory(d.device, sc.memory, nullptr);
    sc.mapped = nullptr;
    sc.buffer = VK_NULL_HANDLE;
    sc.memory = VK_NULL_HANDLE;
    sc.bufferSize = 0;
    sc.drawnText.clear();
}

// Command buffers and sync objects on the presenting queue's family.
bool ensureSlots(SwapchainData& sc, uint32_t family) {
    DeviceData& d = *sc.device;
    if (sc.poolFamily == family && sc.slots.size() == sc.images.size()) return true;
    if (sc.pool) {
        for (auto& slot : sc.slots)
            if (slot.submitted) d.WaitForFences(d.device, 1, &slot.fence, VK_TRUE, 1000000000ull);
        for (auto& slot : sc.slots) {
            d.DestroyFence(d.device, slot.fence, nullptr);
            d.DestroySemaphore(d.device, slot.done, nullptr);
        }
        sc.slots.clear();
        d.DestroyCommandPool(d.device, sc.pool, nullptr);
        sc.pool = VK_NULL_HANDLE;
    }
    VkCommandPoolCreateInfo pool{VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
    pool.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    pool.queueFamilyIndex = family;
    if (d.CreateCommandPool(d.device, &pool, nullptr, &sc.pool) != VK_SUCCESS) return false;
    sc.poolFamily = family;
    sc.slots.resize(sc.images.size());
    for (auto& slot : sc.slots) {
        VkCommandBufferAllocateInfo alloc{VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
        alloc.commandPool = sc.pool;
        alloc.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        alloc.commandBufferCount = 1;
        if (d.AllocateCommandBuffers(d.device, &alloc, &slot.cmd) != VK_SUCCESS) return false;
        // A dispatchable handle made by a layer needs the loader's dispatch pointer.
        if (d.setLoaderData) d.setLoaderData(d.device, slot.cmd);
        else *reinterpret_cast<void**>(slot.cmd) = *reinterpret_cast<void**>(d.device);
        VkFenceCreateInfo fence{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
        VkSemaphoreCreateInfo sem{VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
        if (d.CreateFence(d.device, &fence, nullptr, &slot.fence) != VK_SUCCESS ||
            d.CreateSemaphore(d.device, &sem, nullptr, &slot.done) != VK_SUCCESS) return false;
    }
    return true;
}

// The box drawn into a host-visible buffer when the text changed.
bool ensureBox(SwapchainData& sc, const std::vector<std::string>& lines, const std::string& text) {
    if (text == sc.drawnText && sc.buffer) return true;
    DeviceData& d = *sc.device;
    // By the picture's height; WOLFCE_OVERLAY_SCALE (1 to 6) picks one.
    int scale = ce::overlay::overlayScaleFor(sc.extent.height, sc.sizeStep);
    if (const char* wanted = std::getenv("WOLFCE_OVERLAY_SCALE"))
        if (const int n = std::atoi(wanted); n >= 1 && n <= 6) scale = n;
    const auto box = ce::overlay::renderText(lines, scale);
    if (box.width <= 0 || box.height <= 0) return false;
    const auto bytes = ce::overlay::packPixels(box, sc.pixels);
    if (bytes.size() > sc.bufferSize) {
        // A bigger buffer: wait for frames still copying from the old one.
        for (auto& slot : sc.slots)
            if (slot.submitted) d.WaitForFences(d.device, 1, &slot.fence, VK_TRUE, 1000000000ull);
        if (sc.mapped) d.UnmapMemory(d.device, sc.memory);
        if (sc.buffer) d.DestroyBuffer(d.device, sc.buffer, nullptr);
        if (sc.memory) d.FreeMemory(d.device, sc.memory, nullptr);
        sc.mapped = nullptr; sc.buffer = VK_NULL_HANDLE; sc.memory = VK_NULL_HANDLE; sc.bufferSize = 0;
        const VkDeviceSize size = std::max<VkDeviceSize>(bytes.size(), 64 * 1024);
        VkBufferCreateInfo info{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        info.size = size;
        info.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
        info.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (d.CreateBuffer(d.device, &info, nullptr, &sc.buffer) != VK_SUCCESS) return false;
        VkMemoryRequirements req{};
        d.GetBufferMemoryRequirements(d.device, sc.buffer, &req);
        uint32_t type = UINT32_MAX;
        const VkMemoryPropertyFlags want = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        for (uint32_t i = 0; i < d.memory.memoryTypeCount; ++i)
            if ((req.memoryTypeBits & (1u << i)) && (d.memory.memoryTypes[i].propertyFlags & want) == want) { type = i; break; }
        if (type == UINT32_MAX) return false;
        VkMemoryAllocateInfo alloc{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
        alloc.allocationSize = req.size;
        alloc.memoryTypeIndex = type;
        if (d.AllocateMemory(d.device, &alloc, nullptr, &sc.memory) != VK_SUCCESS) return false;
        if (d.BindBufferMemory(d.device, sc.buffer, sc.memory, 0) != VK_SUCCESS) return false;
        if (d.MapMemory(d.device, sc.memory, 0, VK_WHOLE_SIZE, 0, &sc.mapped) != VK_SUCCESS) { sc.mapped = nullptr; return false; }
        sc.bufferSize = size;
    }
    std::memcpy(sc.mapped, bytes.data(), bytes.size());
    sc.boxWidth = box.width;
    sc.boxHeight = box.height;
    sc.drawnText = text;
    return true;
}

void recordCopy(SwapchainData& sc, ImageSlot& slot, VkImage image) {
    DeviceData& d = *sc.device;
    d.ResetCommandBuffer(slot.cmd, 0);
    VkCommandBufferBeginInfo begin{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    begin.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    d.BeginCommandBuffer(slot.cmd, &begin);
    VkImageMemoryBarrier toCopy{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
    toCopy.srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT;
    toCopy.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    toCopy.oldLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
    toCopy.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    toCopy.srcQueueFamilyIndex = toCopy.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    toCopy.image = image;
    toCopy.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
    d.CmdPipelineBarrier(slot.cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0,
                         nullptr, 1, &toCopy);
    VkBufferImageCopy region{};
    region.bufferRowLength = static_cast<uint32_t>(sc.boxWidth);
    region.bufferImageHeight = static_cast<uint32_t>(sc.boxHeight);
    region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
    int boxX = kMargin, boxY = kMargin;
    ce::overlay::placeBox(sc.placement, static_cast<int>(sc.extent.width), static_cast<int>(sc.extent.height),
                          sc.boxWidth, sc.boxHeight, kMargin, boxX, boxY);
    region.imageOffset = {boxX, boxY, 0};
    region.imageExtent = {std::min<uint32_t>(sc.boxWidth, sc.extent.width - static_cast<uint32_t>(boxX)),
                          std::min<uint32_t>(sc.boxHeight, sc.extent.height - static_cast<uint32_t>(boxY)), 1};
    d.CmdCopyBufferToImage(slot.cmd, sc.buffer, image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &region);
    VkImageMemoryBarrier toPresent = toCopy;
    toPresent.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    toPresent.dstAccessMask = VK_ACCESS_MEMORY_READ_BIT;
    toPresent.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    toPresent.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
    d.CmdPipelineBarrier(slot.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, nullptr, 0,
                         nullptr, 1, &toPresent);
    d.EndCommandBuffer(slot.cmd);
}

// Diagnostics: the frame `image` (with the overlay copied in) read back and
// written as a PPM file, once. Runs on `queue` after the overlay's copy.
void dumpFrame(SwapchainData& sc, VkQueue queue, VkImage image, VkSemaphore after, const char* path) {
    DeviceData& d = *sc.device;
    const VkDeviceSize size = static_cast<VkDeviceSize>(sc.extent.width) * sc.extent.height * 4;
    VkBufferCreateInfo info{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
    info.size = size;
    info.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    VkBuffer buffer = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    if (d.CreateBuffer(d.device, &info, nullptr, &buffer) != VK_SUCCESS) return;
    VkMemoryRequirements req{};
    d.GetBufferMemoryRequirements(d.device, buffer, &req);
    uint32_t type = UINT32_MAX;
    const VkMemoryPropertyFlags want = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    for (uint32_t i = 0; i < d.memory.memoryTypeCount; ++i)
        if ((req.memoryTypeBits & (1u << i)) && (d.memory.memoryTypes[i].propertyFlags & want) == want) { type = i; break; }
    VkMemoryAllocateInfo alloc{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
    alloc.allocationSize = req.size;
    alloc.memoryTypeIndex = type;
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    void* mapped = nullptr;
    VkCommandBufferAllocateInfo cb{VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
    cb.commandPool = sc.pool;
    cb.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cb.commandBufferCount = 1;
    VkFenceCreateInfo fi{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    if (type != UINT32_MAX && d.AllocateMemory(d.device, &alloc, nullptr, &memory) == VK_SUCCESS &&
        d.BindBufferMemory(d.device, buffer, memory, 0) == VK_SUCCESS &&
        d.AllocateCommandBuffers(d.device, &cb, &cmd) == VK_SUCCESS && d.CreateFence(d.device, &fi, nullptr, &fence) == VK_SUCCESS) {
        if (d.setLoaderData) d.setLoaderData(d.device, cmd);
        VkCommandBufferBeginInfo begin{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
        d.BeginCommandBuffer(cmd, &begin);
        VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
        b.srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT;
        b.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        b.oldLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        b.srcQueueFamilyIndex = b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        b.image = image;
        b.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        d.CmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
        VkBufferImageCopy region{};
        region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
        region.imageExtent = {sc.extent.width, sc.extent.height, 1};
        d.CmdCopyImageToBuffer(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buffer, 1, &region);
        b.srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        b.dstAccessMask = VK_ACCESS_MEMORY_READ_BIT;
        b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        b.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        d.CmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
        d.EndCommandBuffer(cmd);
        // Waits for the overlay's copy and signals the same semaphore again for present.
        VkPipelineStageFlags stage = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
        VkSubmitInfo submit{VK_STRUCTURE_TYPE_SUBMIT_INFO};
        submit.waitSemaphoreCount = 1;
        submit.pWaitSemaphores = &after;
        submit.pWaitDstStageMask = &stage;
        submit.commandBufferCount = 1;
        submit.pCommandBuffers = &cmd;
        submit.signalSemaphoreCount = 1;
        submit.pSignalSemaphores = &after;
        if (d.QueueSubmit(queue, 1, &submit, fence) == VK_SUCCESS &&
            d.WaitForFences(d.device, 1, &fence, VK_TRUE, 5000000000ull) == VK_SUCCESS &&
            d.MapMemory(d.device, memory, 0, VK_WHOLE_SIZE, 0, &mapped) == VK_SUCCESS) {
            if (FILE* f = std::fopen(path, "wb")) {
                std::fprintf(f, "P6\n%u %u\n255\n", sc.extent.width, sc.extent.height);
                const auto* p = static_cast<const uint8_t*>(mapped);
                for (VkDeviceSize i = 0; i < size; i += 4) {
                    uint8_t rgb[3];
                    uint32_t v;
                    std::memcpy(&v, p + i, 4);
                    switch (sc.pixels) {
                    case ce::overlay::PixelFormat::Bgra8: rgb[0] = p[i + 2]; rgb[1] = p[i + 1]; rgb[2] = p[i]; break;
                    case ce::overlay::PixelFormat::Rgba8: rgb[0] = p[i]; rgb[1] = p[i + 1]; rgb[2] = p[i + 2]; break;
                    case ce::overlay::PixelFormat::A2b10g10r10:
                        rgb[0] = (v & 1023) >> 2; rgb[1] = ((v >> 10) & 1023) >> 2; rgb[2] = ((v >> 20) & 1023) >> 2; break;
                    case ce::overlay::PixelFormat::A2r10g10b10:
                        rgb[0] = ((v >> 20) & 1023) >> 2; rgb[1] = ((v >> 10) & 1023) >> 2; rgb[2] = (v & 1023) >> 2; break;
                    }
                    std::fwrite(rgb, 1, 3, f);
                }
                std::fclose(f);
                logLine("dumped a %ux%u frame to %s", sc.extent.width, sc.extent.height, path);
            }
            d.UnmapMemory(d.device, memory);
        }
    }
    if (fence) d.DestroyFence(d.device, fence, nullptr);
    if (memory) d.FreeMemory(d.device, memory, nullptr);
    if (buffer) d.DestroyBuffer(d.device, buffer, nullptr);
}

} // namespace

// ── Instance ──

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceLayerProperties(
    uint32_t* propertyCount, VkLayerProperties* properties) {
    if (!propertyCount) return VK_ERROR_INITIALIZATION_FAILED;
    if (!properties) { *propertyCount = 1; return VK_SUCCESS; }
    if (*propertyCount == 0) return VK_INCOMPLETE;
    properties[0] = layerProperties();
    *propertyCount = 1;
    return VK_SUCCESS;
}

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceExtensionProperties(
    const char*, uint32_t* propertyCount, VkExtensionProperties*) {
    if (!propertyCount) return VK_ERROR_INITIALIZATION_FAILED;
    *propertyCount = 0;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL wolfEnumerateDeviceExtensionProperties(
    VkPhysicalDevice physical, const char* layerName, uint32_t* count, VkExtensionProperties* properties) {
    if (layerName && std::strcmp(layerName, kLayerName) == 0) {
        if (!count) return VK_ERROR_INITIALIZATION_FAILED;
        *count = 0;
        return VK_SUCCESS;
    }
    PFN_vkEnumerateDeviceExtensionProperties next = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_instances.find(keyOf(physical));
        if (it != g_instances.end()) next = it->second.EnumerateDeviceExtensions;
    }
    return next ? next(physical, layerName, count, properties) : VK_ERROR_INITIALIZATION_FAILED;
}

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR VkResult VKAPI_CALL vkCreateInstance(
    const VkInstanceCreateInfo* createInfo, const VkAllocationCallbacks* allocator, VkInstance* instance) {
    auto* link = instanceLink(createInfo);
    if (!link || !link->u.pLayerInfo || !link->u.pLayerInfo->pfnNextGetInstanceProcAddr) return VK_ERROR_INITIALIZATION_FAILED;
    auto gipa = link->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    auto next = reinterpret_cast<PFN_vkCreateInstance>(gipa(VK_NULL_HANDLE, "vkCreateInstance"));
    if (!next) return VK_ERROR_INITIALIZATION_FAILED;
    link->u.pLayerInfo = link->u.pLayerInfo->pNext;
    const VkResult result = next(createInfo, allocator, instance);
    if (result != VK_SUCCESS) return result;
    InstanceData data;
    data.instance = *instance;
    data.gipa = gipa;
    data.DestroyInstance = reinterpret_cast<PFN_vkDestroyInstance>(gipa(*instance, "vkDestroyInstance"));
    data.GetMemoryProperties = reinterpret_cast<PFN_vkGetPhysicalDeviceMemoryProperties>(
        gipa(*instance, "vkGetPhysicalDeviceMemoryProperties"));
    data.GetQueueFamilies = reinterpret_cast<PFN_vkGetPhysicalDeviceQueueFamilyProperties>(
        gipa(*instance, "vkGetPhysicalDeviceQueueFamilyProperties"));
    data.GetSurfaceCapabilities = reinterpret_cast<PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR>(
        gipa(*instance, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR"));
    data.EnumerateDeviceExtensions = reinterpret_cast<PFN_vkEnumerateDeviceExtensionProperties>(
        gipa(*instance, "vkEnumerateDeviceExtensionProperties"));
    std::lock_guard lock(g_mutex);
    g_instances[keyOf(*instance)] = data;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL wolfDestroyInstance(VkInstance instance, const VkAllocationCallbacks* allocator) {
    PFN_vkDestroyInstance next = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_instances.find(keyOf(instance));
        if (it == g_instances.end()) return;
        next = it->second.DestroyInstance;
        g_instances.erase(it);
    }
    if (next) next(instance, allocator);
}

// ── Device ──

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR VkResult VKAPI_CALL vkCreateDevice(
    VkPhysicalDevice physical, const VkDeviceCreateInfo* createInfo, const VkAllocationCallbacks* allocator, VkDevice* device) {
    auto* link = deviceChain(createInfo, VK_LAYER_LINK_INFO);
    if (!link || !link->u.pLayerInfo || !link->u.pLayerInfo->pfnNextGetInstanceProcAddr) return VK_ERROR_INITIALIZATION_FAILED;
    auto gipa = link->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    auto gdpa = link->u.pLayerInfo->pfnNextGetDeviceProcAddr;
    const InstanceData* inst = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_instances.find(keyOf(physical));
        if (it != g_instances.end()) inst = &it->second;
    }
    auto next = reinterpret_cast<PFN_vkCreateDevice>(gipa(inst ? inst->instance : VK_NULL_HANDLE, "vkCreateDevice"));
    if (!next) return VK_ERROR_INITIALIZATION_FAILED;
    PFN_vkSetDeviceLoaderData setLoaderData = nullptr;
    if (auto* callback = deviceChain(createInfo, VK_LOADER_DATA_CALLBACK)) setLoaderData = callback->u.pfnSetDeviceLoaderData;
    link->u.pLayerInfo = link->u.pLayerInfo->pNext;
    const VkResult result = next(physical, createInfo, allocator, device);
    if (result != VK_SUCCESS || !gdpa) return result;

    DeviceData data;
    data.device = *device;
    data.physical = physical;
    data.gdpa = gdpa;
    data.setLoaderData = setLoaderData;
    data.instance = inst;
#define WOLF_LOAD(name) data.name = reinterpret_cast<PFN_vk##name>(gdpa(*device, "vk" #name));
    WOLF_DEVICE_FUNCTIONS(WOLF_LOAD)
#undef WOLF_LOAD
    if (inst && inst->GetMemoryProperties) inst->GetMemoryProperties(physical, &data.memory);
    if (inst && inst->GetQueueFamilies) {
        uint32_t n = 0;
        inst->GetQueueFamilies(physical, &n, nullptr);
        data.families.resize(n);
        inst->GetQueueFamilies(physical, &n, data.families.data());
    }
    std::lock_guard lock(g_mutex);
    g_devices[keyOf(*device)] = std::move(data);
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL wolfDestroyDevice(VkDevice device, const VkAllocationCallbacks* allocator) {
    PFN_vkDestroyDevice next = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_devices.find(keyOf(device));
        if (it == g_devices.end()) return;
        for (auto sc = g_swapchains.begin(); sc != g_swapchains.end();) {
            if (sc->second.device == &it->second) { releaseResources(sc->second); sc = g_swapchains.erase(sc); }
            else ++sc;
        }
        next = it->second.DestroyDevice;
        g_devices.erase(it);
    }
    if (next) next(device, allocator);
}

static VKAPI_ATTR void VKAPI_CALL wolfGetDeviceQueue(VkDevice device, uint32_t family, uint32_t index, VkQueue* queue) {
    std::lock_guard lock(g_mutex);
    auto it = g_devices.find(keyOf(device));
    if (it == g_devices.end()) return;
    it->second.GetDeviceQueue(device, family, index, queue);
    if (queue && *queue) it->second.queueFamily[*queue] = family;
}

static VKAPI_ATTR void VKAPI_CALL wolfGetDeviceQueue2(VkDevice device, const VkDeviceQueueInfo2* info, VkQueue* queue) {
    std::lock_guard lock(g_mutex);
    auto it = g_devices.find(keyOf(device));
    if (it == g_devices.end() || !it->second.GetDeviceQueue2) return;
    it->second.GetDeviceQueue2(device, info, queue);
    if (queue && *queue) it->second.queueFamily[*queue] = info->queueFamilyIndex;
}

// ── Swapchain ──

static VKAPI_ATTR VkResult VKAPI_CALL wolfCreateSwapchainKHR(VkDevice device, const VkSwapchainCreateInfoKHR* info,
                                                            const VkAllocationCallbacks* allocator, VkSwapchainKHR* swapchain) {
    DeviceData* d = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_devices.find(keyOf(device));
        if (it != g_devices.end()) d = &it->second;
    }
    if (!d || !d->CreateSwapchainKHR) return VK_ERROR_INITIALIZATION_FAILED;
    VkSwapchainCreateInfoKHR changed = *info;
    ce::overlay::PixelFormat pixels{};
    bool canDraw = pixelFormatOf(info->imageFormat, pixels) && info->imageArrayLayers == 1;
    if (canDraw && !(info->imageUsage & VK_IMAGE_USAGE_TRANSFER_DST_BIT)) {
        VkSurfaceCapabilitiesKHR caps{};
        if (d->instance && d->instance->GetSurfaceCapabilities &&
            d->instance->GetSurfaceCapabilities(d->physical, info->surface, &caps) == VK_SUCCESS &&
            (caps.supportedUsageFlags & VK_IMAGE_USAGE_TRANSFER_DST_BIT))
            changed.imageUsage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
        else
            canDraw = false;
    }
    // Diagnostics: one frame copied back to a file ($WOLFCE_OVERLAY_DUMP) needs
    // the images to be a copy source too.
    if (canDraw && std::getenv("WOLFCE_OVERLAY_DUMP")) changed.imageUsage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    const VkResult result = d->CreateSwapchainKHR(device, &changed, allocator, swapchain);
    if (result != VK_SUCCESS) return result;
    SwapchainData sc;
    sc.device = d;
    sc.extent = info->imageExtent;
    sc.format = info->imageFormat;
    sc.pixels = pixels;
    sc.canDraw = canDraw && sc.extent.width > kMargin * 2 && sc.extent.height > kMargin * 2;
    uint32_t n = 0;
    d->GetSwapchainImagesKHR(device, *swapchain, &n, nullptr);
    sc.images.resize(n);
    d->GetSwapchainImagesKHR(device, *swapchain, &n, sc.images.data());
    logLine("swapchain %ux%u format %d images %u: %s", sc.extent.width, sc.extent.height, static_cast<int>(sc.format), n,
            sc.canDraw ? "the overlay can draw" : "the overlay cannot draw on this swapchain");
    std::lock_guard lock(g_mutex);
    g_swapchains[*swapchain] = std::move(sc);
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL wolfDestroySwapchainKHR(VkDevice device, VkSwapchainKHR swapchain,
                                                         const VkAllocationCallbacks* allocator) {
    PFN_vkDestroySwapchainKHR next = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_devices.find(keyOf(device));
        if (it == g_devices.end()) return;
        next = it->second.DestroySwapchainKHR;
        if (auto sc = g_swapchains.find(swapchain); sc != g_swapchains.end()) {
            releaseResources(sc->second);
            g_swapchains.erase(sc);
        }
    }
    if (next) next(device, swapchain, allocator);
}

static VKAPI_ATTR VkResult VKAPI_CALL wolfQueuePresentKHR(VkQueue queue, const VkPresentInfoKHR* info) {
    PFN_vkQueuePresentKHR next = nullptr;
    VkPresentInfoKHR changed = *info;
    VkSemaphore lastSignal = VK_NULL_HANDLE;
    {
        std::lock_guard lock(g_mutex);
        auto dev = g_devices.find(keyOf(queue));
        if (dev == g_devices.end()) return VK_ERROR_DEVICE_LOST;
        DeviceData& d = dev->second;
        next = d.QueuePresentKHR;
        const std::string& text = currentText();
        auto family = d.queueFamily.find(queue);
        const bool usable = family != d.queueFamily.end() && family->second < d.families.size() &&
                            (d.families[family->second].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT));
        // A leading "@top-right" line says where the box goes.
        std::string body = text;
        int sizeStep = 0;
        const ce::overlay::Placement placement = ce::overlay::takePlacement(body, &sizeStep);
        const auto lines = body.empty() || !usable ? std::vector<std::string>() : ce::overlay::overlayLines(body);
        for (uint32_t i = 0; i < info->swapchainCount && !lines.empty(); ++i) {
            auto it = g_swapchains.find(info->pSwapchains[i]);
            if (it == g_swapchains.end() || !it->second.canDraw) continue;
            SwapchainData& sc = it->second;
            const uint32_t index = info->pImageIndices[i];
            if (index >= sc.images.size()) continue;
            sc.placement = placement;
            sc.sizeStep = sizeStep;
            if (!ensureSlots(sc, family->second) || !ensureBox(sc, lines, text)) { sc.canDraw = false; continue; }
            ImageSlot& slot = sc.slots[index];
            if (slot.submitted) {
                d.WaitForFences(d.device, 1, &slot.fence, VK_TRUE, 1000000000ull);
                d.ResetFences(d.device, 1, &slot.fence);
                slot.submitted = false;
            }
            recordCopy(sc, slot, sc.images[index]);
            std::vector<VkPipelineStageFlags> stages;
            VkSubmitInfo submit{VK_STRUCTURE_TYPE_SUBMIT_INFO};
            if (lastSignal == VK_NULL_HANDLE) {
                submit.waitSemaphoreCount = info->waitSemaphoreCount;
                submit.pWaitSemaphores = info->pWaitSemaphores;
            } else {
                submit.waitSemaphoreCount = 1;
                submit.pWaitSemaphores = &lastSignal;
            }
            stages.assign(submit.waitSemaphoreCount, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT);
            submit.pWaitDstStageMask = stages.data();
            submit.commandBufferCount = 1;
            submit.pCommandBuffers = &slot.cmd;
            submit.signalSemaphoreCount = 1;
            submit.pSignalSemaphores = &slot.done;
            if (d.QueueSubmit(queue, 1, &submit, slot.fence) != VK_SUCCESS) { sc.canDraw = false; continue; }
            slot.submitted = true;
            lastSignal = slot.done;
            static int frames = 0;
            if (const char* dump = std::getenv("WOLFCE_OVERLAY_DUMP"); dump && *dump && ++frames == 60)
                dumpFrame(sc, queue, sc.images[index], slot.done, dump);
            if (!sc.loggedDraw) {
                logLine("drew the overlay (%d x %d) on a %ux%u frame", sc.boxWidth, sc.boxHeight, sc.extent.width, sc.extent.height);
                sc.loggedDraw = true;
            }
        }
    }
    if (!next) return VK_ERROR_DEVICE_LOST;
    if (lastSignal != VK_NULL_HANDLE) {
        // The game's semaphores were waited on by the copy; present waits on the copy.
        changed.waitSemaphoreCount = 1;
        changed.pWaitSemaphores = &lastSignal;
    }
    return next(queue, &changed);
}

// ── Entry points ──

static PFN_vkVoidFunction deviceHook(const char* name) {
    struct Hook { const char* name; PFN_vkVoidFunction fn; };
    static const Hook hooks[] = {
        {"vkDestroyDevice", reinterpret_cast<PFN_vkVoidFunction>(wolfDestroyDevice)},
        {"vkGetDeviceQueue", reinterpret_cast<PFN_vkVoidFunction>(wolfGetDeviceQueue)},
        {"vkGetDeviceQueue2", reinterpret_cast<PFN_vkVoidFunction>(wolfGetDeviceQueue2)},
        {"vkCreateSwapchainKHR", reinterpret_cast<PFN_vkVoidFunction>(wolfCreateSwapchainKHR)},
        {"vkDestroySwapchainKHR", reinterpret_cast<PFN_vkVoidFunction>(wolfDestroySwapchainKHR)},
        {"vkQueuePresentKHR", reinterpret_cast<PFN_vkVoidFunction>(wolfQueuePresentKHR)},
    };
    for (const auto& h : hooks)
        if (std::strcmp(name, h.name) == 0) return h.fn;
    return nullptr;
}

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetDeviceProcAddr(
    VkDevice device, const char* name) {
    if (!name) return nullptr;
    if (std::strcmp(name, "vkGetDeviceProcAddr") == 0) return reinterpret_cast<PFN_vkVoidFunction>(vkGetDeviceProcAddr);
    if (auto hook = deviceHook(name)) return hook;
    if (!device) return nullptr;
    PFN_vkGetDeviceProcAddr next = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_devices.find(keyOf(device));
        if (it != g_devices.end()) next = it->second.gdpa;
    }
    return next ? next(device, name) : nullptr;
}

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(
    VkInstance instance, const char* name) {
    if (!name) return nullptr;
    struct Hook { const char* name; PFN_vkVoidFunction fn; };
    static const Hook hooks[] = {
        {"vkGetInstanceProcAddr", reinterpret_cast<PFN_vkVoidFunction>(vkGetInstanceProcAddr)},
        {"vkGetDeviceProcAddr", reinterpret_cast<PFN_vkVoidFunction>(vkGetDeviceProcAddr)},
        {"vkEnumerateInstanceLayerProperties", reinterpret_cast<PFN_vkVoidFunction>(vkEnumerateInstanceLayerProperties)},
        {"vkEnumerateInstanceExtensionProperties", reinterpret_cast<PFN_vkVoidFunction>(vkEnumerateInstanceExtensionProperties)},
        {"vkEnumerateDeviceExtensionProperties", reinterpret_cast<PFN_vkVoidFunction>(wolfEnumerateDeviceExtensionProperties)},
        {"vkCreateInstance", reinterpret_cast<PFN_vkVoidFunction>(vkCreateInstance)},
        {"vkDestroyInstance", reinterpret_cast<PFN_vkVoidFunction>(wolfDestroyInstance)},
        {"vkCreateDevice", reinterpret_cast<PFN_vkVoidFunction>(vkCreateDevice)},
    };
    for (const auto& h : hooks)
        if (std::strcmp(name, h.name) == 0) return h.fn;
    if (auto hook = deviceHook(name)) return hook;
    if (!instance) return nullptr;
    PFN_vkGetInstanceProcAddr next = nullptr;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_instances.find(keyOf(instance));
        if (it != g_instances.end()) next = it->second.gipa;
    }
    return next ? next(instance, name) : nullptr;
}

extern "C" __attribute__((visibility("default"))) VKAPI_ATTR VkResult VKAPI_CALL vkNegotiateLoaderLayerInterfaceVersion(
    VkNegotiateLayerInterface* version) {
    if (!version || version->sType != LAYER_NEGOTIATE_INTERFACE_STRUCT) return VK_ERROR_INITIALIZATION_FAILED;
    version->loaderLayerInterfaceVersion =
        std::min(version->loaderLayerInterfaceVersion, static_cast<uint32_t>(CURRENT_LOADER_LAYER_INTERFACE_VERSION));
    version->pfnGetInstanceProcAddr = vkGetInstanceProcAddr;
    version->pfnGetDeviceProcAddr = vkGetDeviceProcAddr;
    version->pfnGetPhysicalDeviceProcAddr = nullptr;
    return VK_SUCCESS;
}

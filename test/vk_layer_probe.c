// Loads the system Vulkan loader, creates an instance (the layers named in
// VK_INSTANCE_LAYERS load then), and prints which file of /proc/self/maps
// contains argv[1]: the overlay layer of this program's bitness must be the
// one loaded. Built 64-bit and 32-bit for test_vulkan_overlay_bitness.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    // PROBE_GLOBAL=1: the loader's symbols in the global scope, as in a game
    // linked against libvulkan. A layer whose own vkGetInstanceProcAddr then
    // resolved to the loader's sent vkEnumeratePhysicalDevices in circles.
    const int global = getenv("PROBE_GLOBAL") != NULL;
    void* loader = dlopen("libvulkan.so.1", RTLD_NOW | (global ? RTLD_GLOBAL : 0));
    if (!loader) { printf("NOLOADER\n"); return 3; }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(loader, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance create = gipa ? (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance") : NULL;
    if (!create) { printf("NOLOADER\n"); return 3; }
    VkApplicationInfo app = {VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo info = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    info.pApplicationInfo = &app;
    VkInstance instance = VK_NULL_HANDLE;
    VkResult r = create(&info, NULL, &instance);
    FILE* maps = fopen("/proc/self/maps", "r");
    char line[4096];
    const char* found = NULL;
    static char path[4096];
    while (maps && fgets(line, sizeof line, maps))
        if (strstr(line, argv[1])) { char* p = strchr(line, '/'); if (p) { strncpy(path, p, sizeof path - 1); found = path; } break; }
    if (maps) fclose(maps);
    printf("RESULT %d\nMAPPED %s", (int)r, found ? found : "none\n");
    fflush(stdout);
    if (r == VK_SUCCESS && global) {
        PFN_vkEnumeratePhysicalDevices devices = (PFN_vkEnumeratePhysicalDevices)gipa(instance, "vkEnumeratePhysicalDevices");
        uint32_t count = 0;
        const VkResult listed = devices ? devices(instance, &count, NULL) : VK_ERROR_INITIALIZATION_FAILED;
        printf("DEVICES %d %u\n", (int)listed, count);
        fflush(stdout);
    }
    if (r == VK_SUCCESS) {
        PFN_vkDestroyInstance destroy = (PFN_vkDestroyInstance)gipa(instance, "vkDestroyInstance");
        if (destroy) destroy(instance, NULL);
    }
    return 0;
}
